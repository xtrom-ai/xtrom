package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"syscall"
	"time"
)

// The proxy refuses some destinations at the socket layer (net.Dialer.Control), on the IP actually being
// dialed AFTER DNS resolution, so an allowlisted name that resolves (or is rebound) to one is still refused.
// Both hold even with allowlistOnly=false.
var (
	// Link-local and cloud instance-metadata addresses: never reachable, whatever the configuration.
	errEgressMetadataDial = errors.New("egress to link-local / instance-metadata address refused")
	// errEgressIntelDial: the resolved address is listed by the workspace's intel (a domain pointing at known C2).
	errEgressIntelDial = errors.New("egress to an address listed by threat intel refused")
	// Loopback, private, CGNAT and multicast addresses: the customer's internal network and this host.
	// Reachable only inside a range the operator opens with XTROM_EGRESS_PRIVATE_CIDRS.
	errEgressPrivateDial = errors.New("egress to a loopback or private address refused (open a range with XTROM_EGRESS_PRIVATE_CIDRS)")
)

// IMDS endpoints that are not inside the link-local ranges (AWS IPv6 IMDS, Alibaba Cloud).
var egressMetadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
}

var cgnat = netip.MustParsePrefix("100.64.0.0/10")

// Ranges that are never the public Internet: "this network" (0/8, which Linux routes to this host), the IETF
// protocol block, benchmarking, reserved and broadcast. Refused like private addresses (an operator can open one).
var reservedV4 = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("240.0.0.0/4"),
}

// IPv6 addresses that carry an IPv4 address inside them, so an internal IPv4 target can't be reached through a
// translator or tunnel by writing it as IPv6.
var (
	nat64WellKnown = netip.MustParsePrefix("64:ff9b::/96")   // RFC 6052: the IPv4 address is the last 32 bits
	nat64Local     = netip.MustParsePrefix("64:ff9b:1::/48") // RFC 8215: local-use, embedding varies: refuse all
	sixToFour      = netip.MustParsePrefix("2002::/16")      // RFC 3056: the IPv4 address is bits 16–47
	teredo         = netip.MustParsePrefix("2001::/32")      // RFC 4380: client IPv4 obfuscated in the last 32 bits
	siteLocal      = netip.MustParsePrefix("fec0::/10")      // deprecated site-local, still routed on some networks
)

// embeddedV4 is the IPv4 address an IPv6 translation or tunnel address carries, if any.
func embeddedV4(ip netip.Addr) (netip.Addr, bool) {
	if !ip.Is6() {
		return netip.Addr{}, false
	}
	b := ip.As16()
	switch {
	case nat64WellKnown.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]}), true
	case sixToFour.Contains(ip):
		return netip.AddrFrom4([4]byte{b[2], b[3], b[4], b[5]}), true
	case teredo.Contains(ip):
		return netip.AddrFrom4([4]byte{b[12] ^ 0xff, b[13] ^ 0xff, b[14] ^ 0xff, b[15] ^ 0xff}), true
	}
	return netip.Addr{}, false
}

// egressPrivateOpen is the set of internal ranges the operator opened (XTROM_EGRESS_PRIVATE_CIDRS), set once
// at start by setEgressPrivateCIDRs. Empty: every internal address is refused.
var egressPrivateOpen []netip.Prefix

// setEgressPrivateCIDRs parses a comma-separated CIDR list. An invalid entry is an error (the gateway refuses
// to start rather than guess what the operator meant).
func setEgressPrivateCIDRs(csv string) error {
	var out []netip.Prefix
	for _, s := range strings.Split(csv, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return fmt.Errorf("XTROM_EGRESS_PRIVATE_CIDRS: %q is not a CIDR", s)
		}
		out = append(out, p.Masked())
	}
	egressPrivateOpen = out
	return nil
}

// egressRefusal is why a dial to ip is refused, or nil.
func egressRefusal(ip netip.Addr) error {
	ip = ip.Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() {
		return errEgressMetadataDial
	}
	for _, m := range egressMetadataAddrs {
		if ip == m {
			return errEgressMetadataDial
		}
	}
	if v4, ok := embeddedV4(ip); ok {
		if err := egressRefusal(v4); err != nil {
			return err // the IPv4 address inside decides, opened ranges included
		}
	}
	internal := ip.IsLoopback() || ip.IsPrivate() || ip.IsMulticast() || cgnat.Contains(ip) ||
		nat64Local.Contains(ip) || siteLocal.Contains(ip)
	for _, p := range reservedV4 {
		internal = internal || p.Contains(ip)
	}
	if internal {
		for _, p := range egressPrivateOpen {
			if p.Contains(ip) {
				return nil
			}
		}
		return errEgressPrivateDial
	}
	if c := egressIntel.Load(); c != nil {
		if e, ok := c.lookupAddr(ip); ok && e.Action == "block" {
			return fmt.Errorf("%w (%s)", errEgressIntelDial, e.Cat)
		}
	}
	return nil
}

// egressDialRefused reports whether err is one of the dial guard's refusals, and which.
func egressDialRefused(err error) (error, bool) {
	for _, e := range []error{errEgressMetadataDial, errEgressPrivateDial, errEgressIntelDial} {
		if errors.Is(err, e) {
			return e, true
		}
	}
	return nil, false
}

func egressDialControl(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return errEgressMetadataDial // unparseable dial target → fail closed
	}
	return egressRefusal(ap.Addr())
}

func newEgressDialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{Timeout: timeout, Control: egressDialControl}
}

// newEgressTransport is http.DefaultTransport with the guarded dialer.
func newEgressTransport(dialTimeout time.Duration) *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	d := newEgressDialer(dialTimeout)
	t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return d.DialContext(ctx, network, addr)
	}
	return t
}
