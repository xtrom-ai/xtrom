// Package netaddr reads host strings the way the four Xtrom engines must agree on: IPv4 in the forms HTTP clients
// accept (shortened, hex, octal, one number), IPv6 with IPv4 carried inside it, and cloud instance-metadata
// destinations. It mirrors xtrom-engine/xtrom/core.py (_ipv4_int, _v6_hextets, _embedded_v4, _ip_kind,
// is_cloud_metadata) character for character; target_golden.json and fuzz_golden.json gate the parity.
//
// The readers are written out by hand rather than with net/netip on purpose: the standard parsers accept and
// reject different strings in each language, and a decision must not depend on which runtime made it.
package netaddr

import "strings"

const hexDigits = "0123456789abcdefABCDEF"

var v4Private = [][2]uint64{
	{0x00000000, 8},  // 0.0.0.0/8
	{0x0A000000, 8},  // 10.0.0.0/8
	{0x64400000, 10}, // 100.64.0.0/10
	{0x7F000000, 8},  // 127.0.0.0/8
	{0xA9FE0000, 16}, // 169.254.0.0/16
	{0xAC100000, 12}, // 172.16.0.0/12
	{0xC0A80000, 16}, // 192.168.0.0/16
}

func isPrivateV4(n uint64) bool {
	for _, p := range v4Private {
		if n>>(32-p[1]) == p[0]>>(32-p[1]) {
			return true
		}
	}
	return false
}

func digitVal(c byte) uint64 {
	switch {
	case c >= '0' && c <= '9':
		return uint64(c - '0')
	case c >= 'a' && c <= 'f':
		return uint64(c-'a') + 10
	default:
		return uint64(c-'A') + 10
	}
}

// IPv4 is the IPv4 address a host string names, read like the WHATWG URL parser and inet_aton: one to four
// dot-separated parts, each decimal, 0x hex or 0-prefixed octal, the last part filling the remaining bytes.
func IPv4(h string) (uint64, bool) {
	if h == "" || len(h) > 64 {
		return 0, false
	}
	parts := strings.Split(h, ".")
	if len(parts) > 4 {
		return 0, false
	}
	nums := make([]uint64, 0, 4)
	for _, p := range parts {
		var digits, ok string
		var base uint64
		switch {
		case strings.HasPrefix(p, "0x") || strings.HasPrefix(p, "0X"):
			digits, base, ok = p[2:], 16, hexDigits
		case len(p) > 1 && p[0] == '0':
			digits, base, ok = p[1:], 8, "01234567"
		default:
			digits, base, ok = p, 10, "0123456789"
			if digits == "" {
				return 0, false
			}
		}
		var n uint64
		for i := 0; i < len(digits); i++ {
			if !strings.ContainsRune(ok, rune(digits[i])) {
				return 0, false
			}
			n = n*base + digitVal(digits[i])
			if n > 0xFFFFFFFF {
				return 0, false
			}
		}
		nums = append(nums, n)
	}
	last := nums[len(nums)-1]
	nums = nums[:len(nums)-1]
	for _, n := range nums {
		if n > 255 {
			return 0, false
		}
	}
	if last >= uint64(1)<<(8*(4-len(nums))) {
		return 0, false
	}
	out := last
	for i, n := range nums {
		out += n << (8 * (3 - i))
	}
	return out, true
}

// dottedV4 is a strict dotted quad (no leading zeros): the only IPv4 form allowed inside IPv6.
func dottedV4(s string) (uint64, bool) {
	parts := strings.Split(s, ".")
	if len(parts) != 4 {
		return 0, false
	}
	var out uint64
	for _, p := range parts {
		if p == "" || len(p) > 3 || (len(p) > 1 && p[0] == '0') {
			return 0, false
		}
		var n uint64
		for i := 0; i < len(p); i++ {
			if p[i] < '0' || p[i] > '9' {
				return 0, false
			}
			n = n*10 + uint64(p[i]-'0')
		}
		if n > 255 {
			return 0, false
		}
		out = out<<8 | n
	}
	return out, true
}

func v6Groups(x string) ([]uint64, bool) {
	if x == "" {
		return nil, true
	}
	var out []uint64
	for _, g := range strings.Split(x, ":") {
		if len(g) < 1 || len(g) > 4 {
			return nil, false
		}
		var n uint64
		for i := 0; i < len(g); i++ {
			if !strings.ContainsRune(hexDigits, rune(g[i])) {
				return nil, false
			}
			n = n*16 + digitVal(g[i])
		}
		out = append(out, n)
	}
	return out, true
}

// V6Hextets expands an IPv6 literal to 8 hextets. A zone (`%eth0`) is ignored.
func V6Hextets(s string) ([]uint64, bool) {
	if !strings.Contains(s, ":") || len(s) > 64 {
		return nil, false
	}
	s, _, _ = strings.Cut(s, "%")
	var tail []uint64
	lastColon := strings.LastIndex(s, ":")
	if strings.Contains(s[lastColon+1:], ".") {
		n, ok := dottedV4(s[lastColon+1:])
		if !ok {
			return nil, false
		}
		tail = []uint64{n >> 16, n & 0xFFFF}
		s = s[:lastColon+1] + "0:0"
	}
	halves := strings.Split(s, "::")
	if len(halves) > 2 {
		return nil, false
	}
	head, ok := v6Groups(halves[0])
	if !ok {
		return nil, false
	}
	var rest []uint64
	if len(halves) == 2 {
		if rest, ok = v6Groups(halves[1]); !ok {
			return nil, false
		}
	}
	fill := 8 - len(head) - len(rest)
	if (len(halves) == 2 && fill < 1) || (len(halves) == 1 && fill != 0) {
		return nil, false
	}
	out := append([]uint64{}, head...)
	if len(halves) == 2 {
		out = append(out, make([]uint64, fill)...)
	}
	out = append(out, rest...)
	if tail != nil {
		out[6], out[7] = tail[0], tail[1]
	}
	return out, true
}

func allZero(x []uint64) bool {
	for _, v := range x {
		if v != 0 {
			return false
		}
	}
	return true
}

// embeddedV4 is the IPv4 address an IPv6 address carries: IPv4-mapped, NAT64 (64:ff9b::/96), 6to4 (2002::/16)
// or Teredo (2001:0::/32, client address inverted).
func embeddedV4(x []uint64) (uint64, bool) {
	low := x[6]<<16 | x[7]
	switch {
	case allZero(x[:5]) && x[5] == 0xFFFF:
		return low, true
	case x[0] == 0x64 && x[1] == 0xFF9B && allZero(x[2:6]):
		return low, true
	case x[0] == 0x2002:
		return x[1]<<16 | x[2], true
	case x[0] == 0x2001 && x[1] == 0:
		return low ^ 0xFFFFFFFF, true
	}
	return 0, false
}

// Kind is "private" or "public" for an IP literal, "" for anything else. Mirrors core._ip_kind.
func Kind(h string) string {
	if n, ok := IPv4(h); ok {
		if isPrivateV4(n) {
			return "private"
		}
		return "public"
	}
	x, ok := V6Hextets(h)
	if !ok {
		return ""
	}
	if n, ok := embeddedV4(x); ok {
		if isPrivateV4(n) {
			return "private"
		}
		return "public"
	}
	if allZero(x[:7]) && x[7] == 1 {
		return "private" // ::1
	}
	if x[0]&0xFE00 == 0xFC00 || x[0]&0xFFC0 == 0xFE80 {
		return "private" // fc00::/7, fe80::/10
	}
	return "public"
}

// CloudMetadataNames are the providers' instance-metadata host names.
var CloudMetadataNames = map[string]bool{"metadata.google.internal": true, "metadata.goog": true,
	"instance-data.ec2.internal": true}

// hostKey is the host a destination value names: lower-cased, without scheme, user-info, path, port,
// brackets, zone or trailing dot. Reads raw values (`169.254.169.254:80/latest`) as well as URLs.
func hostKey(v string) string {
	s := strings.ToLower(strings.TrimSpace(v))
	switch {
	case strings.HasPrefix(s, "http://"):
		s = s[7:]
	case strings.HasPrefix(s, "https://"):
		s = s[8:]
	}
	if i := strings.IndexAny(s, "/\\?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if e := strings.Index(s, "]"); e >= 0 {
			s = s[1:e]
		} else {
			s = s[1:]
		}
	} else if strings.Count(s, ":") == 1 {
		s, _, _ = strings.Cut(s, ":")
	}
	s, _, _ = strings.Cut(s, "%")
	return strings.TrimRight(s, ".")
}

// IsCloudMetadata reports whether a destination is a cloud instance-metadata service or a link-local
// address, however it is written. Mirrors core.is_cloud_metadata.
func IsCloudMetadata(host string) bool {
	h := hostKey(host)
	if CloudMetadataNames[h] {
		return true
	}
	n, ok := IPv4(h)
	if !ok {
		x, ok6 := V6Hextets(h)
		if !ok6 {
			return false
		}
		if x[0]&0xFFC0 == 0xFE80 {
			return true
		}
		if x[0] == 0xFD00 && x[1] == 0xEC2 && allZero(x[2:7]) && x[7] == 0x254 {
			return true // fd00:ec2::254 (AWS IPv6 IMDS)
		}
		if n, ok = embeddedV4(x); !ok {
			return false
		}
	}
	return n>>16 == 0xA9FE || n == 0x646464C8 // 169.254.0.0/16, 100.100.100.200 (Alibaba Cloud)
}

// metadataArgTokens: arg-name tokens whose values say where a call connects, for the metadata check only.
// Mirrors core.METADATA_ARG_TOKENS (EGRESS_HOST_TOKENS plus names of hosts, addresses and commands).
var metadataArgTokens = map[string]bool{"host": true, "url": true, "uri": true, "endpoint": true, "webhook": true,
	"callback": true, "destination": true, "dest": true, "domain": true, "server": true, "to": true,
	"target": true, "address": true, "addr": true, "ip": true, "hostname": true, "base": true, "proxy": true,
	"link": true, "href": true, "src": true, "origin": true, "remote": true, "upstream": true, "location": true,
	"site": true, "command": true, "cmd": true, "cmdline": true, "script": true, "shell": true, "exec": true,
	"args": true, "argv": true, "code": true}

const metaWS = " \t\n\r\f\v"

func isWordSep(c byte) bool { return strings.IndexByte(metaWS+"\"'`,;|&(){}<>", c) >= 0 }

// MetadataIn is the first cloud-metadata or link-local destination in one argument, "" for none. Mirrors
// core.metadata_in: every word of an argument named for a destination or a command, of a list or object, or of a
// value with no spaces; a word's destination follows its first "://" (any scheme), a leading "//", or else its last "=". Prose that
// only mentions an address is not a destination. The separators are ASCII, so reading bytes matches every engine.
func MetadataIn(name, value string) string {
	t := strings.Trim(value, metaWS)
	named := false
	for _, x := range strings.Split(strings.ToLower(name), "_") {
		named = named || metadataArgTokens[x]
	}
	if !named && !strings.HasPrefix(t, "[") && !strings.HasPrefix(t, "{") && strings.ContainsAny(t, metaWS) {
		return ""
	}
	start := 0
	for i := 0; i <= len(value); i++ {
		if i < len(value) && !isWordSep(value[i]) {
			continue
		}
		word := value[start:i]
		start = i + 1
		rest := word
		if j := strings.Index(word, "://"); j >= 0 {
			rest = word[j+3:]
		} else if strings.HasPrefix(word, "//") {
			rest = word[2:]
		} else {
			rest = word[strings.LastIndex(word, "=")+1:]
		}
		if !strings.Contains(rest, "[") {
			rest = strings.TrimRight(rest, "]")
		}
		if rest != "" && IsCloudMetadata(rest) {
			return hostKey(rest)
		}
	}
	return ""
}
