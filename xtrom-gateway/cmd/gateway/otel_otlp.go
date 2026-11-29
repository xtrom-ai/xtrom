// OTLP/HTTP JSON exporter for the frozen v1 span.
//
// Ships the AuditSpan across the process boundary to a customer OTLP
// collector (Grafana Agent, OpenTelemetry Collector, Datadog OTLP
// receiver, etc.). Uses the JSON encoding of the OTLP/HTTP protocol
// (spec: OTLP/HTTP v1.0.0, path /v1/traces) so no protobuf dependency
// enters the binary. The wire keys below are pinned by the OTLP spec,
// NOT by us — do not rename to match our internal camelCase.
//
// Reliability contract — same as every other observability path:
//   - Emit MUST NOT block the enforcement hot path. Export runs in a
//     goroutine off a bounded channel; drops rather than blocks under
//     backpressure. Enforcement latency is unchanged by a slow / dead
//     collector.
//   - Emit MUST NOT panic the process. All errors and panics are
//     swallowed and logged; observability failures cannot change a
//     verdict (invariant #1).
//   - Emit MUST NOT hold a Lambda open past handler return. The
//     exporter's HTTP client has a hard 2-second timeout. On Lambda
//     the exporter is unsafe (frozen goroutines drop in-flight spans);
//     callers gate on XTROM_S3_SINK_ASYNC / Fargate-only.
//
// Configured via:
//
//	XTROM_OTEL_OTLP_ENDPOINT    e.g. http://collector.mesh.local:4318
//	XTROM_OTEL_OTLP_HEADERS     comma-separated k=v (e.g. auth token)
//	XTROM_OTEL_OTLP_BUFFER      channel buffer size (default 512)
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strings"
	"sync/atomic"
	"time"
)

// otlpEndpointPath is pinned by the OTLP/HTTP specification. Do not
// change — customers point their collector at the base URL and this
// constant is the well-known path.
const otlpEndpointPath = "/v1/traces"

// otlpTimeout caps each POST. Set aggressively so a stuck collector
// cannot drain the buffered channel or delay Fargate shutdown.
const otlpTimeout = 2 * time.Second

// OTLPHTTPExporter is a minimal, zero-dependency OTLP/HTTP JSON exporter
// for the frozen v1 span shape. It is the production alternative to
// stdoutSpanExporter for real customer deployments.
type OTLPHTTPExporter struct {
	url     string
	headers map[string]string
	ch      chan otlpSpan
	client  *http.Client
	dropped uint64 // atomic counter; observable at shutdown
}

// otlpSpan is the internal queue element — the exact pair the wire
// transport needs to serialize. Kept separate from AuditSpan so the
// spec-mandated key names live only in this file.
type otlpSpan struct {
	name       string
	attributes map[string]any
}

// NewOTLPHTTPExporter constructs an exporter and starts the drain
// goroutine. Pass endpoint = "" to disable (returns nil, caller opts
// out via NewOTelSink). Malformed endpoints log and disable — we never
// panic on misconfiguration; a broken exporter is an ops issue, not a
// crash.
func NewOTLPHTTPExporter(endpoint string, headers map[string]string, buffer int) *OTLPHTTPExporter {
	endpoint = strings.TrimRight(strings.TrimSpace(endpoint), "/")
	if endpoint == "" {
		return nil
	}
	if buffer <= 0 {
		buffer = 512
	}
	e := &OTLPHTTPExporter{
		url:     endpoint + otlpEndpointPath,
		headers: headers,
		ch:      make(chan otlpSpan, buffer),
		client:  &http.Client{Timeout: otlpTimeout},
	}
	go e.drain()
	return e
}

// Export queues a span for asynchronous POST. Under backpressure the
// span is dropped and the dropped counter increments; enforcement is
// never blocked. Matches SpanExporter interface.
func (e *OTLPHTTPExporter) Export(name string, attributes map[string]any) {
	if e == nil || e.ch == nil {
		return
	}
	select {
	case e.ch <- otlpSpan{name: name, attributes: attributes}:
	default:
		atomic.AddUint64(&e.dropped, 1)
	}
}

// Dropped returns the count of spans lost to backpressure. Ops read
// this at shutdown / via a metrics endpoint to alert on a stuck
// collector.
func (e *OTLPHTTPExporter) Dropped() uint64 {
	if e == nil {
		return 0
	}
	return atomic.LoadUint64(&e.dropped)
}

// drain is the single background goroutine. One HTTP POST per span
// keeps the wire simple; batching is a later optimization and requires
// tracking retries + partial success responses per the spec.
func (e *OTLPHTTPExporter) drain() {
	defer func() {
		// recover so a panic in json.Marshal / http.NewRequestWithContext
		// on a malformed span cannot take down the process.
		if r := recover(); r != nil {
			log.Printf("otlp exporter drain panicked, restarting: %v", r)
			go e.drain()
		}
	}()
	for span := range e.ch {
		e.post(span)
	}
}

// post serializes a single span to the OTLP/HTTP JSON envelope and POSTs
// it. Envelope structure is pinned by the OTLP spec (v1.0.0):
//
//	{ resourceSpans: [
//	    { resource: { attributes: [...] },
//	      scopeSpans: [
//	        { scope: { name: "xtrom-gateway" },
//	          spans: [ { name, kind, attributes: [...] } ] } ] } ] }
//
// We ship one resourceSpans+scopeSpans+span per POST — no batching yet.
func (e *OTLPHTTPExporter) post(s otlpSpan) {
	// Build attributes list once for reuse in the resource+span sections.
	attrList := toOTLPAttributes(s.attributes)

	envelope := map[string]any{
		"resourceSpans": []any{map[string]any{
			"resource": map[string]any{
				"attributes": []any{
					kvAttr("service.name", "xtrom-gateway"),
					kvAttr("telemetry.sdk.name", "xtrom-gateway/otel-json"),
					kvAttr("telemetry.sdk.language", "go"),
				},
			},
			"scopeSpans": []any{map[string]any{
				"scope": map[string]any{"name": "xtrom-gateway", "version": "v1"},
				"spans": []any{map[string]any{
					"name":       s.name,
					"kind":       1, // SPAN_KIND_INTERNAL — no upstream/downstream context to link
					"attributes": attrList,
				}},
			}},
		}},
	}

	body, err := json.Marshal(envelope)
	if err != nil {
		log.Printf("otlp exporter marshal: %v", err)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), otlpTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		log.Printf("otlp exporter build request: %v", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range e.headers {
		req.Header.Set(k, v)
	}
	resp, err := e.client.Do(req)
	if err != nil {
		log.Printf("otlp exporter post: %v", err)
		return
	}
	// Even on 4xx/5xx we drain the body so the connection can be reused.
	// A partial-success (2xx with rejected count) is not retried here —
	// retry is a later concern; the WORM audit remains the source of
	// truth for compliance.
	_ = resp.Body.Close()
}

// toOTLPAttributes converts our map[string]any attribute map to the OTLP
// KeyValue array shape. Only string and int64 values appear in the
// frozen v1 span (see attributeKeys); everything else stringifies. Keys
// are emitted in a stable order for wire determinism.
func toOTLPAttributes(m map[string]any) []any {
	if len(m) == 0 {
		return nil
	}
	// Frozen keys first, then extras alphabetically. Determinism helps
	// with replay + snapshot testing on the collector side.
	out := make([]any, 0, len(m))
	for _, k := range attributeKeys {
		if v, ok := m[k]; ok {
			out = append(out, kvAttr(k, v))
		}
	}
	// Emit extras. Skip already-emitted frozen keys.
	seen := make(map[string]struct{}, len(attributeKeys))
	for _, k := range attributeKeys {
		seen[k] = struct{}{}
	}
	// Collect + sort extras.
	extras := make([]string, 0, len(m))
	for k := range m {
		if _, done := seen[k]; done {
			continue
		}
		extras = append(extras, k)
	}
	sortStrings(extras)
	for _, k := range extras {
		out = append(out, kvAttr(k, m[k]))
	}
	return out
}

// kvAttr shapes a single KeyValue entry per OTLP spec — the wire key
// under "value" is one of stringValue / intValue / boolValue / etc.
// We only need string + int64 today; extend as new attribute types land.
func kvAttr(k string, v any) map[string]any {
	kv := map[string]any{"key": k}
	switch x := v.(type) {
	case string:
		kv["value"] = map[string]any{"stringValue": x}
	case int:
		kv["value"] = map[string]any{"intValue": int64(x)}
	case int64:
		kv["value"] = map[string]any{"intValue": x}
	case bool:
		kv["value"] = map[string]any{"boolValue": x}
	default:
		// Fallback — stringify. Better a stringified representation on the
		// wire than a dropped span; the WORM audit still has the exact value.
		buf, _ := json.Marshal(v)
		kv["value"] = map[string]any{"stringValue": string(buf)}
	}
	return kv
}

// sortStrings avoids an import of sort just for this one call — the
// extras list is short (rarely more than a handful) so a simple insertion
// sort is fine and keeps the exporter's dependency footprint minimal.
func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j-1] > s[j]; j-- {
			s[j-1], s[j] = s[j], s[j-1]
		}
	}
}

// parseOTLPHeaders parses XTROM_OTEL_OTLP_HEADERS format:
//
//	"authorization=Bearer x,x-tenant=alpha"
//
// into a map. Malformed entries are skipped with a warning — we never
// hard-fail on ops misconfiguration in an observability path.
func parseOTLPHeaders(raw string) map[string]string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	out := make(map[string]string)
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		eq := strings.IndexByte(entry, '=')
		if eq <= 0 {
			log.Printf("otlp exporter: ignoring malformed header entry %q (want key=value)", entry)
			continue
		}
		k := strings.TrimSpace(entry[:eq])
		v := strings.TrimSpace(entry[eq+1:])
		if k == "" {
			continue
		}
		out[k] = v
	}
	return out
}
