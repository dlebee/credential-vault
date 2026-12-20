package components

import (
	"net/url"
	"strings"
)

// isHTTPSURL reports whether raw is an https URL with empty username and
// password and a plain ASCII host. Any other outcome is the lab
// validator's single refusal, "url must be https".
//
// The URL must parse with net/url. The host must be letters, digits,
// hyphens, and dots, plus an optional :port. A non-ASCII host is refused.
// A label that starts with "xn--" is refused, whatever it would decode to.
// Go is stricter than JavaScript's new URL on purpose. Plugins must use
// ASCII host names.
func isHTTPSURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	if u.Scheme != "https" {
		return false
	}
	if u.User != nil {
		if u.User.Username() != "" {
			return false
		}
		if pass, set := u.User.Password(); set && pass != "" {
			return false
		}
	}
	host := u.Hostname()
	if host == "" || !asciiHost(host) {
		return false
	}
	if endsInANumber(host) {
		if _, ok := parseIPv4(host); !ok {
			return false
		}
	}
	return validPort(u.Port())
}

// asciiHost reports whether host is letters, digits, hyphens, and dots,
// and no label starts with xn--. The check is on bytes: any byte >= 0x80
// fails, so a non-ASCII host is refused.
func asciiHost(host string) bool {
	for i := 0; i < len(host); i++ {
		c := host[i]
		if !asciiHostByte(c) {
			return false
		}
	}
	for _, label := range strings.Split(host, ".") {
		if len(label) >= 4 && strings.EqualFold(label[:4], "xn--") {
			return false
		}
	}
	return true
}

func asciiHostByte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
		(c >= '0' && c <= '9') || c == '-' || c == '.'
}

// validPort reports whether p is empty or a decimal port from 0 through
// 65535. net/url already rejects a non-digit port; this also refuses a
// value JavaScript's new URL refuses.
func validPort(p string) bool {
	if p == "" {
		return true
	}
	n := 0
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c < '0' || c > '9' {
			return false
		}
		d := int(c - '0')
		if n > (65535-d)/10 {
			return false
		}
		n = n*10 + d
	}
	return true
}

func endsInANumber(host string) bool {
	parts := strings.Split(host, ".")
	if len(parts) == 0 {
		return false
	}
	if parts[len(parts)-1] == "" {
		if len(parts) == 1 {
			return false
		}
		parts = parts[:len(parts)-1]
	}
	last := parts[len(parts)-1]
	if last != "" && allDigits(last) {
		return true
	}
	// A part that is a well-formed IPv4 number still "ends in a number"
	// when the value does not fit in 32 bits. The IPv4 parser then refuses it.
	_, syntaxOK, _ := parseIPv4Number(last)
	return syntaxOK
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func parseIPv4(input string) (uint32, bool) {
	parts := strings.Split(input, ".")
	if len(parts) > 0 && parts[len(parts)-1] == "" {
		if len(parts) == 1 {
			return 0, false
		}
		parts = parts[:len(parts)-1]
	}
	if len(parts) == 0 || len(parts) > 4 {
		return 0, false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		if p == "" {
			return 0, false
		}
		n, syntaxOK, fits := parseIPv4Number(p)
		if !syntaxOK || !fits {
			return 0, false
		}
		nums[i] = n
	}
	for i := 0; i < len(nums)-1; i++ {
		if nums[i] > 255 {
			return 0, false
		}
	}
	k := 5 - len(nums)
	limit := uint64(1) << (8 * uint(k))
	if nums[len(nums)-1] >= limit {
		return 0, false
	}
	ipv4 := nums[len(nums)-1]
	for i := 0; i < len(nums)-1; i++ {
		shift := uint(8 * (3 - i))
		ipv4 += nums[i] << shift
	}
	return uint32(ipv4), true
}

// parseIPv4Number parses one IPv4 part. syntaxOK is false when a digit does
// not belong to the radix (08 is not octal). fits is false when the part is
// well formed but larger than 2^32-1, which still counts as a number.
func parseIPv4Number(s string) (v uint64, syntaxOK, fits bool) {
	if s == "" {
		return 0, false, false
	}
	radix := 10
	rest := s
	if len(s) >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		radix = 16
		rest = s[2:]
		if rest == "" {
			return 0, true, true
		}
	} else if len(s) >= 2 && s[0] == '0' {
		radix = 8
		rest = s[1:]
	}
	fits = true
	for i := 0; i < len(rest); i++ {
		d := unhex(rest[i])
		if d < 0 || d >= radix {
			return 0, false, false
		}
		if !fits {
			continue
		}
		if v > (^uint64(0)-uint64(d))/uint64(radix) {
			fits = false
			v = 0
			continue
		}
		next := v*uint64(radix) + uint64(d)
		if next > 0xFFFFFFFF {
			fits = false
			v = 0
			continue
		}
		v = next
	}
	return v, true, fits
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	default:
		return -1
	}
}
