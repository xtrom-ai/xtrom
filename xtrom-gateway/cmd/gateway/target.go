package main

// Target signals: WHAT a call touched, as categories + a host fingerprint — never the raw destination,
// path or argument values. Parity with xtrom.core.target_signals and the TS targetSignals, pinned by
// xtrom-engine/target_golden.json:
//
//	dest_class  allowlisted | internal | ip_literal | public   (the primary destination)
//	dest_fp     first 32 hex of sha256(lowercased host, port stripped) — unsalted on purpose so the
//	            control plane can match known-bad services; an internal name is not sent in clear
//	dest_root_fp  the same fingerprint of the last two labels of a ≥3-label DNS host
//	dest_count  how many destinations the call names (1–16)
//	path_class  credentials | system | temp | home | workspace | other   (first path-like arg)
//	arg_bytes   lt_1k | lt_10k | lt_100k | ge_100k
//	amount_band lt_100 | lt_500 | lt_1k | lt_2500 | lt_5k | le_10k | gt_10k   (the amount arg, when finite)
//	arg_data    sorted classes of personal data in non-destination args: card | emails | ssn (result pii rules)
//	arg_names   sorted argument names, never values. All or nothing: at most maxArgNames, every name identifier-shaped
//	            (argNameRe) and not data-shaped (argNameDataRe: 6 digits or 16 hex characters in a row)

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math"
	"net"
	"regexp"
	"sort"
	"strings"
)

type targetSignals struct {
	DestClass  string
	DestFp     string
	DestRootFp string
	DestCount  int
	ToFp       string
	PathClass  string
	ArgBytes   string
	AmountBand string
	ArgData    []string
	ArgNames   []string
}

var (
	argNameRe     = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]{0,63}$`)
	argNameDataRe = regexp.MustCompile(`[0-9]{6}|[0-9A-Fa-f]{16}`)
)

// argNamesOf: the call's argument names in sorted order, or nil when any could carry data or there are too many.
func argNamesOf(sortedKeys []string) []string {
	if len(sortedKeys) == 0 || len(sortedKeys) > maxArgNames {
		return nil
	}
	for _, k := range sortedKeys {
		if !argNameRe.MatchString(k) || argNameDataRe.MatchString(k) {
			return nil
		}
	}
	return append([]string(nil), sortedKeys...)
}

const maxArgNames = 32

var (
	internalSuffixes = []string{".internal", ".local", ".localhost", ".lan", ".home", ".corp", ".intranet"}
	pathTokens       = map[string]bool{"path": true, "file": true, "filename": true, "filepath": true, "dir": true,
		"directory": true, "src": true, "dst": true, "source": true, "target": true, "dest": true, "folder": true}
	credMarkers = []string{"/.ssh/", "id_rsa", "id_ed25519", "/.aws/", "/.env", ".netrc", ".npmrc", ".pypirc",
		".git-credentials", "/.kube/config", "/.docker/config.json", "/.gnupg/", "credentials"}
	systemPrefixes = []string{"/etc/", "/usr/", "/bin/", "/sbin/", "/var/", "/proc/", "/sys/", "/boot/", "/root/", "c:/windows/"}
	tempPrefixes   = []string{"/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/"}
	homePrefixes   = []string{"~/", "/users/", "/home/"}
	privateNets    = mustCIDRs("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.168.0.0/16", "::1/128", "fc00::/7", "fe80::/10")
	driveRx       = regexp.MustCompile(`^[a-z]:/`)
	drivePathRx   = regexp.MustCompile(`^[A-Za-z]:[\\/]`)
	dotv4LeadZero = regexp.MustCompile(`(^|\.)0\d`)
)

func mustCIDRs(cidrs ...string) []*net.IPNet {
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, c := range cidrs {
		if _, n, err := net.ParseCIDR(c); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func stripPort(host string) string {
	h := strings.TrimRight(strings.ToLower(strings.TrimSpace(host)), ".")
	if strings.HasPrefix(h, "[") {
		if e := strings.Index(h, "]"); e >= 0 {
			return h[1:e]
		}
		return h[1:]
	}
	if strings.Count(h, ":") == 1 {
		h = strings.SplitN(h, ":", 2)[0]
	}
	return h
}

// ipKind returns "private" / "public" for an IP literal, "" otherwise.
func ipKind(h string) string {
	if !strings.Contains(h, ":") && dotv4LeadZero.MatchString(h) {
		return "" // Python's ipaddress rejects leading zeros; so do we
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	for _, n := range privateNets {
		if n.Contains(ip) {
			return "private"
		}
	}
	return "public"
}

func destClassOf(host string, allow map[string]bool) string {
	if allow[host] {
		return "allowlisted"
	}
	h := stripPort(host)
	switch ipKind(h) {
	case "private":
		return "internal"
	case "public":
		return "ip_literal"
	}
	if h == "localhost" || !strings.Contains(h, ".") {
		return "internal"
	}
	for _, s := range internalSuffixes {
		if strings.HasSuffix(h, s) {
			return "internal"
		}
	}
	return "public"
}

// destinationArgTokens: arg-name tokens that name WHO or WHERE a call sends to (parity with the
// engine's DEFAULT_DESTINATION_ARGS). Matched per "_"-separated token.
var destinationArgTokens = map[string]bool{
	"to": true, "cc": true, "bcc": true, "recipient": true, "recipients": true, "email": true, "emails": true,
	"address": true, "url": true, "uri": true, "host": true, "domain": true, "endpoint": true, "webhook": true,
	"iban": true, "account": true, "phone": true, "channel": true, "user": true, "users": true,
	"participants": true, "attendees": true, "member": true, "members": true, "destination": true,
	"dest": true, "target": true, "remote": true, "repo": true, "bucket": true,
}

func isDestinationArg(name string) bool {
	for _, tok := range strings.Split(strings.ToLower(name), "_") {
		if destinationArgTokens[tok] {
			return true
		}
	}
	return false
}

// toFingerprint is every destination a call names, as one fingerprint (parity with the engine's
// to_fingerprint): the host of each URL value, the full lower-cased identifier of every other
// destination arg (a JSON-array value counts element by element). Domain-separated from dest_fp, so an
// approval scoped to one recipient never covers another address at the same domain. "" when none.
func toFingerprint(args map[string]Arg) string {
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	items := map[string]bool{}
	for _, k := range keys {
		v := args[k].Value
		vals := []string{v}
		if strings.HasPrefix(strings.TrimSpace(v), "[") {
			var arr []any
			if json.Unmarshal([]byte(v), &arr) == nil {
				vals = vals[:0]
				for _, x := range arr {
					vals = append(vals, stringify(x))
				}
			}
		}
		named := isDestinationArg(k)
		for _, x := range vals {
			sx := strings.TrimSpace(x)
			if sx == "" {
				continue
			}
			if strings.HasPrefix(sx, "http://") || strings.HasPrefix(sx, "https://") {
				if h := parseHost(sx); h != "" {
					items["host:"+stripPort(h)] = true
				}
			} else if named {
				items["id:"+strings.ToLower(sx)] = true
			}
		}
	}
	if len(items) == 0 {
		return ""
	}
	list := make([]string, 0, len(items))
	for it := range items {
		list = append(list, it)
	}
	sort.Strings(list)
	sum := sha256.Sum256([]byte("xtrom-to\x00" + strings.Join(list, "\n")))
	return hex.EncodeToString(sum[:])[:32]
}

func destFingerprint(host string) string {
	sum := sha256.Sum256([]byte(stripPort(host)))
	return hex.EncodeToString(sum[:])[:32]
}

// destRoot is the last two labels of a ≥3-label DNS host ("" otherwise), so a service that hands
// out random subdomains (abc.oast.fun) still matches its root.
func destRoot(host string) string {
	h := stripPort(host)
	labels := strings.Split(h, ".")
	if len(labels) < 3 || ipKind(h) != "" {
		return ""
	}
	for _, l := range labels {
		if l == "" {
			return ""
		}
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

func hasAnyPrefix(s string, prefixes []string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

func pathClassOf(p string) string {
	s := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(p), `\`, "/"))
	for _, m := range credMarkers {
		if strings.Contains(s, m) {
			return "credentials"
		}
	}
	switch {
	case hasAnyPrefix(s, systemPrefixes):
		return "system"
	case hasAnyPrefix(s, tempPrefixes):
		return "temp"
	case hasAnyPrefix(s, homePrefixes):
		return "home"
	case !strings.HasPrefix(s, "/") && !driveRx.MatchString(s):
		return "workspace"
	}
	return "other"
}

func looksLikePath(v string) bool {
	return hasAnyPrefix(v, []string{"/", "~/", "./", "../"}) || drivePathRx.MatchString(v)
}

// amountBand: where a policy's transfer threshold is likely to sit; le_10k ends AT the built-in hold.
func amountBand(a float64) string {
	for _, e := range []struct {
		edge float64
		band string
	}{{100, "lt_100"}, {500, "lt_500"}, {1000, "lt_1k"}, {2500, "lt_2500"}, {5000, "lt_5k"}} {
		if a < e.edge {
			return e.band
		}
	}
	if a <= 10000 {
		return "le_10k"
	}
	return "gt_10k"
}

func bytesBucket(n int) string {
	switch {
	case n < 1024:
		return "lt_1k"
	case n < 10240:
		return "lt_10k"
	case n < 102400:
		return "lt_100k"
	}
	return "ge_100k"
}

func computeTarget(args map[string]Arg, allow map[string]bool) targetSignals {
	var t targetSignals
	hosts := egressHosts(args)
	host := hostOf(args)
	if host == "" && len(hosts) > 0 {
		host = hosts[0]
	}
	if host != "" {
		t.DestClass, t.DestFp = destClassOf(host, allow), destFingerprint(host)
		if root := destRoot(host); root != "" {
			t.DestRootFp = destFingerprint(root)
		}
	}
	if len(hosts) > 0 || host != "" {
		t.DestCount = min(16, max(1, len(hosts)))
	}
	t.ToFp = toFingerprint(args)
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	total, path, found := 0, "", false
	for _, k := range keys {
		v := args[k].Value
		total += len(v)
		if found || strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
			continue
		}
		named := false
		for _, tok := range strings.Split(strings.ToLower(k), "_") {
			if pathTokens[tok] {
				named = true
				break
			}
		}
		if named || looksLikePath(v) {
			path, found = v, true
		}
	}
	if found {
		t.PathClass = pathClassOf(path)
	}
	t.ArgBytes = bytesBucket(total)
	if amt, ok := amountOf(args); ok && !math.IsInf(amt, 0) && !math.IsNaN(amt) {
		t.AmountBand = amountBand(amt)
	}
	t.ArgData = argDataClasses(args)
	t.ArgNames = argNamesOf(keys) // keys are sorted (byte order; the names are ASCII, so it matches every runtime)
	return t
}

// withTarget stamps target signals on a decision that doesn't carry them yet.
func withTarget(d Decision, args map[string]Arg, allow map[string]bool) Decision {
	if d.ArgBytes != "" {
		return d
	}
	t := computeTarget(args, allow)
	d.DestClass, d.DestFp, d.DestRootFp, d.DestCount, d.PathClass, d.ArgBytes = t.DestClass, t.DestFp, t.DestRootFp, t.DestCount, t.PathClass, t.ArgBytes
	d.AmountBand = t.AmountBand
	if len(t.ArgData) > 0 {
		d.ArgData = t.ArgData
	}
	d.ArgNames = t.ArgNames
	d.ToFp = t.ToFp
	return d
}
