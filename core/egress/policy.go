package egress

import (
	"net"
	"strconv"
	"strings"
)

// addrClass is how an address is treated before a dial.
type addrClass int

const (
	classPublic addrClass = iota
	classLoopback
	classLinkLocal
	classUnspecified
	classMulticast
	classBroadcast
	classPrivate
	classCGNAT
	classULA
)

// wrap names the encoding an address arrived in, when that encoding is not
// the address itself. Empty means a plain IPv4 or IPv6 address.
const (
	wrapNAT64  = "NAT64"
	wrapCompat = "IPv4-compatible"
	wrap6to4   = "6to4"
	wrapTeredo = "Teredo"
)

// allowed reports whether class may be dialed. Private ranges are allowed
// only when privateOK is set. Every other non-public class is refused.
func (c addrClass) allowed(privateOK bool) bool {
	switch c {
	case classPublic:
		return true
	case classPrivate, classCGNAT, classULA:
		return privateOK
	default:
		return false
	}
}

// reason is the short refusal text for a class. wrap is prefixed when the
// address was an encoding of an IPv4 address.
func (c addrClass) reason(wrap string) string {
	var base string
	switch c {
	case classLoopback:
		base = "loopback address"
	case classLinkLocal:
		base = "link-local address"
	case classUnspecified:
		base = "unspecified address"
	case classMulticast:
		base = "multicast address"
	case classBroadcast:
		base = "broadcast address"
	case classPrivate:
		base = "private address"
	case classCGNAT:
		base = "carrier-grade NAT address"
	case classULA:
		base = "unique local address"
	default:
		return ""
	}
	if wrap != "" {
		return wrap + " " + base
	}
	return base
}

// classify unwraps IPv4-mapped, NAT64, IPv4-compatible, 6to4, and Teredo
// addresses and returns the class of the address inside them.
//
// [net.ParseIP] and many resolvers store an IPv4 address as 16 bytes in
// mapped form, so a mapped address is classified as the IPv4 inside it.
// The wrap is left empty for that case: the bytes do not say whether the
// caller wrote dotted IPv4 or ::ffff:. NAT64, the deprecated
// IPv4-compatible form, 6to4, and Teredo are distinguishable, and the
// wrap names them. A Teredo address carries two IPv4 addresses; the
// stricter of the two is returned.
func classify(ip net.IP) (addrClass, string) {
	if ip == nil {
		return classUnspecified, ""
	}
	if v4 := ip.To4(); v4 != nil {
		return classify4(v4), ""
	}
	v6 := ip.To16()
	if v6 == nil {
		return classUnspecified, ""
	}
	// :: and ::1 are IPv6 addresses, not the deprecated IPv4-compatible form.
	if v6.IsUnspecified() {
		return classUnspecified, ""
	}
	if v6.IsLoopback() {
		return classLoopback, ""
	}
	if isNAT64(v6) {
		return classify4(net.IP(v6[12:16])), wrapNAT64
	}
	if isCompat(v6) {
		return classify4(net.IP(v6[12:16])), wrapCompat
	}
	if is6to4(v6) {
		return classify4(net.IP(v6[2:6])), wrap6to4
	}
	if isTeredo(v6) {
		server := classify4(net.IP(v6[4:8]))
		client := classify4(teredoClient(v6))
		return stricter(server, client), wrapTeredo
	}
	return classify6(v6), ""
}

func classify4(ip net.IP) addrClass {
	if len(ip) != net.IPv4len {
		ip = ip.To4()
	}
	if ip == nil || len(ip) != net.IPv4len {
		return classUnspecified
	}
	switch {
	case ip[0] == 127:
		return classLoopback
	case ip[0] == 169 && ip[1] == 254:
		return classLinkLocal
	case ip[0] == 0:
		// 0.0.0.0/8 is "this network", including the unspecified address.
		return classUnspecified
	case ip.Equal(net.IPv4bcast):
		return classBroadcast
	case ip[0] >= 224 && ip[0] <= 239:
		return classMulticast
	case ip[0] == 10:
		return classPrivate
	case ip[0] == 172 && ip[1]&0xf0 == 16:
		return classPrivate
	case ip[0] == 192 && ip[1] == 168:
		return classPrivate
	case ip[0] == 100 && ip[1]&0xc0 == 64:
		return classCGNAT
	default:
		return classPublic
	}
}

func classify6(ip net.IP) addrClass {
	if ip == nil || len(ip) != net.IPv6len {
		return classUnspecified
	}
	switch {
	case ip.IsLoopback():
		return classLoopback
	case ip.IsUnspecified():
		return classUnspecified
	case ip[0] == 0xff:
		return classMulticast
	case ip[0] == 0xfe && ip[1]&0xc0 == 0x80:
		return classLinkLocal
	case ip[0]&0xfe == 0xfc:
		return classULA
	default:
		return classPublic
	}
}

// isNAT64 reports whether ip is in 64:ff9b::/96. ip must be 16 bytes.
func isNAT64(ip net.IP) bool {
	if len(ip) != net.IPv6len {
		return false
	}
	return ip[0] == 0x00 && ip[1] == 0x64 && ip[2] == 0xff && ip[3] == 0x9b &&
		ip[4] == 0 && ip[5] == 0 && ip[6] == 0 && ip[7] == 0 &&
		ip[8] == 0 && ip[9] == 0 && ip[10] == 0 && ip[11] == 0
}

// isCompat reports the deprecated IPv4-compatible form ::/96, excluding
// :: and ::1 which the caller already classified.
func isCompat(ip net.IP) bool {
	if len(ip) != net.IPv6len {
		return false
	}
	for i := 0; i < 12; i++ {
		if ip[i] != 0 {
			return false
		}
	}
	return true
}

// is6to4 reports whether ip is in 2002::/16. ip must be 16 bytes.
func is6to4(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0] == 0x20 && ip[1] == 0x02
}

// isTeredo reports whether ip is in 2001::/32. ip must be 16 bytes.
func isTeredo(ip net.IP) bool {
	return len(ip) == net.IPv6len && ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0 && ip[3] == 0
}

// teredoClient returns the client IPv4 embedded in a Teredo address.
// Those four bytes are stored XOR 0xffffffff. ip must be 16 bytes.
func teredoClient(ip net.IP) net.IP {
	return net.IPv4(ip[12]^0xff, ip[13]^0xff, ip[14]^0xff, ip[15]^0xff).To4()
}

// stricter returns the class that is refused first. An always-refused
// class beats a private class, which beats public.
func stricter(a, b addrClass) addrClass {
	if classRank(b) > classRank(a) {
		return b
	}
	return a
}

func classRank(c addrClass) int {
	switch c {
	case classPublic:
		return 0
	case classPrivate, classCGNAT, classULA:
		return 1
	default:
		return 2
	}
}

// formatIP prints an address for the audit log. An IPv4 address is printed
// in dotted form even when it was stored as 16 bytes.
func formatIP(ip net.IP) string {
	if ip == nil {
		return ""
	}
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

// screen returns the first address that must not be dialed. privateOK
// permits RFC1918, CGNAT, and unique local addresses. An empty reason
// means every address may be dialed.
func screen(ips []net.IP, privateOK bool) (net.IP, string) {
	for _, ip := range ips {
		if ip == nil {
			continue
		}
		class, wrap := classify(ip)
		if !class.allowed(privateOK) {
			return ip, class.reason(wrap)
		}
	}
	return nil, ""
}

// parseLiteral reports whether host is an IP address the system resolver
// would accept, including the short, octal, and hex forms [net.ParseIP]
// misses. A name that is not an address returns ok false.
func parseLiteral(host string) (net.IP, bool) {
	if host == "" {
		return nil, false
	}
	if i := strings.IndexByte(host, '%'); i >= 0 {
		// A zone is only meaningful on an IPv6 literal.
		ip := net.ParseIP(host[:i])
		if ip == nil {
			return nil, false
		}
		return ip, true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip, true
	}
	ip, ok := parseIPv4Loose(host)
	if !ok {
		return nil, false
	}
	return ip, true
}

// parseIPv4Loose parses the inet_aton forms: 1 to 4 parts, each decimal,
// octal with a leading zero, or hex with a 0x prefix. The last part fills
// the remaining bytes.
func parseIPv4Loose(host string) (net.IP, bool) {
	parts := strings.Split(host, ".")
	if len(parts) < 1 || len(parts) > 4 {
		return nil, false
	}
	vals := make([]uint64, len(parts))
	for i, p := range parts {
		v, ok := parseIPv4Atom(p)
		if !ok {
			return nil, false
		}
		vals[i] = v
	}
	var n uint64
	switch len(vals) {
	case 1:
		if vals[0] > 0xffffffff {
			return nil, false
		}
		n = vals[0]
	case 2:
		if vals[0] > 0xff || vals[1] > 0xffffff {
			return nil, false
		}
		n = vals[0]<<24 | vals[1]
	case 3:
		if vals[0] > 0xff || vals[1] > 0xff || vals[2] > 0xffff {
			return nil, false
		}
		n = vals[0]<<24 | vals[1]<<16 | vals[2]
	case 4:
		for _, v := range vals {
			if v > 0xff {
				return nil, false
			}
		}
		n = vals[0]<<24 | vals[1]<<16 | vals[2]<<8 | vals[3]
	}
	return net.IPv4(byte(n>>24), byte(n>>16), byte(n>>8), byte(n)), true
}

func parseIPv4Atom(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	base := 10
	digits := s
	switch {
	case len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X'):
		base = 16
		digits = s[2:]
		if digits == "" {
			return 0, false
		}
	case len(s) >= 2 && s[0] == '0':
		base = 8
		digits = s[1:]
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if err != nil {
		return 0, false
	}
	return v, true
}

// exactHost reports whether rule is an exact name for host, not a wildcard.
// rule is the rule's host:port. host is the CONNECT hostname.
func exactHost(rule, host string) bool {
	h, _, ok := splitRule(rule)
	if !ok {
		return false
	}
	if strings.Contains(h, "*") {
		return false
	}
	return strings.EqualFold(h, host)
}

func splitRule(rule string) (host, port string, ok bool) {
	i := strings.LastIndex(rule, ":")
	if i <= 0 || i == len(rule)-1 {
		return "", "", false
	}
	return rule[:i], rule[i+1:], true
}

// hostPort joins a hostname and port for a JSON body or a coalesce key.
func hostPort(host string, port int) string {
	return net.JoinHostPort(host, strconv.Itoa(port))
}
