package main

import (
	"bufio"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

// The package's tests run their upstreams on 127.0.0.1, so they open loopback the way an operator opens an
// internal range (XTROM_EGRESS_PRIVATE_CIDRS). Tests of the guard itself reset it with withPrivateOpen.
func TestMain(m *testing.M) {
	if err := setEgressPrivateCIDRs("127.0.0.0/8,::1/128"); err != nil {
		panic(err)
	}
	os.Exit(m.Run())
}

func withPrivateOpen(t *testing.T, csv string) {
	t.Helper()
	prev := egressPrivateOpen
	if err := setEgressPrivateCIDRs(csv); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { egressPrivateOpen = prev })
}

func TestEgressDialControlRefusesMetadata(t *testing.T) {
	withPrivateOpen(t, "0.0.0.0/0,::/0") // even with every range opened, metadata stays shut
	blocked := []string{
		"169.254.169.254:80", "169.254.170.2:80", "[fe80::1]:443", "[fd00:ec2::254]:80",
		"100.100.100.200:80", "[::ffff:169.254.169.254]:80", "0.0.0.0:80", "[::]:80", "not-an-ip:80",
	}
	for _, a := range blocked {
		if err := egressDialControl("tcp", a, nil); !errors.Is(err, errEgressMetadataDial) {
			t.Errorf("%s must be refused, got %v", a, err)
		}
	}
}

// The internal network and this host are refused by default (an allowlisted name rebound into 10/8 must not
// reach it), and only a range the operator opened becomes reachable.
func TestEgressDialControlRefusesInternalUnlessOpened(t *testing.T) {
	withPrivateOpen(t, "")
	internal := []string{"127.0.0.1:8080", "[::1]:443", "10.0.0.5:443", "172.16.3.4:80", "192.168.1.10:80",
		"100.64.0.9:80", "[fd12:3456::1]:443", "[::ffff:10.0.0.5]:443", "239.1.1.1:80",
		// reserved IPv4, and internal IPv4 written as IPv6 through NAT64, 6to4 and Teredo
		"0.1.2.3:80", "198.18.0.1:80", "240.0.0.1:80", "255.255.255.255:80", "192.0.0.8:80",
		"[64:ff9b::a00:5]:443", "[64:ff9b::7f00:1]:443", "[2002:a00:5::1]:443", "[2002:c0a8:10a::1]:443",
		"[2001:0:4136:e378:8000:63bf:f5ff:fffa]:443", "[64:ff9b:1::1]:443", "[fec0::1]:443"}
	for _, a := range internal {
		if err := egressDialControl("tcp", a, nil); !errors.Is(err, errEgressPrivateDial) {
			t.Errorf("%s must be refused by default, got %v", a, err)
		}
	}
	// NAT64 of the IMDS address is metadata, refused even inside an opened range
	if err := egressDialControl("tcp", "[64:ff9b::a9fe:a9fe]:80", nil); !errors.Is(err, errEgressMetadataDial) {
		t.Errorf("NAT64 of 169.254.169.254 must be refused as metadata, got %v", err)
	}
	for _, a := range []string{"93.184.216.34:443", "[2606:4700::1111]:443", "[64:ff9b::5db8:d822]:443",
		"[2002:5db8:d822::1]:443"} {
		if err := egressDialControl("tcp", a, nil); err != nil {
			t.Errorf("%s must be dialable, got %v", a, err)
		}
	}
	withPrivateOpen(t, "10.20.0.0/16")
	if err := egressDialControl("tcp", "10.20.1.2:443", nil); err != nil {
		t.Errorf("an opened range must be dialable, got %v", err)
	}
	if err := egressDialControl("tcp", "10.21.1.2:443", nil); !errors.Is(err, errEgressPrivateDial) {
		t.Errorf("outside the opened range stays refused, got %v", err)
	}
	if err := setEgressPrivateCIDRs("10.0.0.0/8,not-a-cidr"); err == nil {
		t.Error("an invalid range must be an error (the gateway refuses to start)")
	}
}

// End to end: with the allowlist off, the proxy still refuses to reach this host.
func TestEgressHTTPLoopbackRefusedByDefault(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(200) }))
	defer up.Close()
	withPrivateOpen(t, "")
	cs := swapSink(t)
	p := newEgress(map[string]bool{}, false)
	rec := proxyRequest(t, p, http.MethodGet, up.URL+"/admin", "", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("loopback fetch must be blocked, got %d %q", rec.Code, rec.Body.String())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.Layer != "L2:egress-deny" {
		t.Fatalf("loopback fetch must audit BLOCK L2:egress-deny, got %+v", d)
	}
}

// Even with the allowlist disabled AND the metadata host explicitly allowlisted, the plain-HTTP
// path must never reach IMDS.
func TestEgressHTTPMetadataBlockedEvenWhenAllowlisted(t *testing.T) {
	cs := swapSink(t)
	p := newEgress(map[string]bool{"169.254.169.254": true}, false)
	rec := proxyRequest(t, p, http.MethodGet, "http://169.254.169.254/latest/meta-data/iam/", "", nil)
	if !isHTTPBlocked(rec) {
		t.Fatalf("IMDS fetch must be blocked, got %d %q", rec.Code, rec.Body.String())
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.Layer != "L2:egress-deny" {
		t.Fatalf("IMDS fetch must audit BLOCK L2:egress-deny, got %+v", d)
	}
}

func TestEgressConnectMetadataRefused(t *testing.T) {
	cs := swapSink(t)
	p := newEgress(map[string]bool{"169.254.169.254:443": true}, false)
	psrv := httptest.NewServer(p)
	defer psrv.Close()
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(psrv.URL, "http://"), 2*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer c.Close()
	_, _ = c.Write([]byte("CONNECT 169.254.169.254:443 HTTP/1.1\r\nHost: 169.254.169.254:443\r\n\r\n"))
	status, _ := bufio.NewReader(c).ReadString('\n')
	if !strings.Contains(status, "403") {
		t.Fatalf("CONNECT to IMDS must be refused with 403, got %q", status)
	}
	if d := lastAudit(t, cs); d.Verdict != "BLOCK" || d.Layer != "L2:egress-deny" {
		t.Fatalf("CONNECT to IMDS must audit BLOCK, got %+v", d)
	}
}
