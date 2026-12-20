package rules

import (
	"errors"
	"fmt"
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Patterns match the manifest rules for vault names, plugin ids, and DNS
// labels. They are repeated here because spec/manifest does not export them.
var (
	vaultNameRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	idRE        = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
	labelRE     = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// Match reports whether rule allows a connection to host on port.
//
// rule is host:port or *.domain:port. Comparison is case-insensitive.
// *.domain matches one or more DNS labels under domain, so
// *.example.com matches a.example.com and a.b.example.com, and does not
// match example.com itself. An IP address never matches, including the
// short, octal, and hex forms the system resolver accepts. An invalid
// rule or port returns false.
func Match(rule, host string, port int) bool {
	if port < 1 || port > 65535 {
		return false
	}
	ruleHost, rulePort, ok := splitHostPort(rule)
	if !ok || rulePort != strconv.Itoa(port) {
		return false
	}
	dest := strings.ToLower(host)
	ruleHost = strings.ToLower(ruleHost)
	if dest == "" || ruleHost == "" || ipShape(dest) {
		return false
	}
	if strings.HasPrefix(ruleHost, "*.") {
		return wildcardMatch(ruleHost, dest)
	}
	return ruleHost == dest
}

// wildcardMatch reports whether host is one or more labels under pattern.
// pattern is *.domain, already lowercased. host is a lowercased name.
func wildcardMatch(pattern, host string) bool {
	if !strings.HasPrefix(pattern, "*.") || strings.Contains(pattern[2:], "*") {
		return false
	}
	suffix := pattern[1:] // ".domain"
	if len(host) <= len(suffix) || !strings.HasSuffix(host, suffix) {
		return false
	}
	prefix := host[:len(host)-len(suffix)]
	if prefix == "" {
		return false
	}
	for _, label := range strings.Split(prefix, ".") {
		if !labelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// specificity ranks a canonical host:port. Higher is a tighter match.
// An exact name outranks every wildcard. A longer wildcard outranks a
// shorter one.
func specificity(rule string) int {
	host, _, ok := splitHostPort(rule)
	if !ok {
		return 0
	}
	host = strings.ToLower(host)
	if strings.HasPrefix(host, "*.") {
		return strings.Count(host, ".")
	}
	return 1000 + strings.Count(host, ".")
}

func canonical(hostport string) (string, error) {
	host, port, ok := splitHostPort(hostport)
	if !ok {
		return "", fmt.Errorf("%q must be host:port", hostport)
	}
	if err := validatePort(port); err != nil {
		return "", err
	}
	if err := validateHost(host); err != nil {
		return "", err
	}
	return strings.ToLower(host) + ":" + port, nil
}

// parseAsk accepts the host string from askHost: a concrete name, or
// name:port. A missing port means 443. Wildcards and IP addresses are
// refused.
func parseAsk(host string) (string, error) {
	if strings.TrimSpace(host) == "" {
		return "", errors.New("host is empty")
	}
	if strings.TrimSpace(host) != host {
		return "", fmt.Errorf("host %q is not a host", host)
	}
	if strings.Contains(host, "://") || strings.ContainsAny(host, " /\\@?#") {
		return "", fmt.Errorf("host %q is not a host", host)
	}
	if !strings.Contains(host, ":") {
		host += ":443"
	}
	canon, err := canonical(host)
	if err != nil {
		return "", err
	}
	if strings.Contains(canon, "*") {
		return "", errors.New("ask host must be a concrete name")
	}
	return canon, nil
}

func checkVault(name string) error {
	if name == "" || len(name) > 255 || !vaultNameRE.MatchString(name) {
		return fmt.Errorf("vault name %q is invalid", name)
	}
	return nil
}

func checkID(name string) error {
	if !idRE.MatchString(name) {
		return fmt.Errorf("name %q is invalid", name)
	}
	return nil
}

func checkPort(port int) error {
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is invalid", port)
	}
	return nil
}

func checkDest(host string) error {
	if host == "" {
		return errors.New("host is empty")
	}
	if strings.TrimSpace(host) != host {
		return fmt.Errorf("host %q is not a host", host)
	}
	if strings.ContainsAny(host, " \t\r\n/\\@?#") || strings.Contains(host, "://") {
		return fmt.Errorf("host %q is not a host", host)
	}
	return nil
}

func validateHost(host string) error {
	if host == "" {
		return errors.New("host is empty")
	}
	if host == "*" {
		return errors.New("bare \"*\" is not allowed")
	}
	if strings.ContainsAny(host, "/\\@ \t") || strings.Contains(host, "://") {
		return fmt.Errorf("host %q is not a domain name", host)
	}
	if strings.HasPrefix(host, "*.") {
		rest := host[2:]
		if rest == "" || strings.Contains(rest, "*") {
			return fmt.Errorf("host %q is not a valid wildcard", host)
		}
		if !strings.Contains(rest, ".") {
			return fmt.Errorf("host %q matches a whole top-level domain", host)
		}
		if ipShape(rest) {
			return fmt.Errorf("host %q: %w", host, ErrIP)
		}
		if err := validateDNS(rest); err != nil {
			return fmt.Errorf("host %q: %w", host, err)
		}
		return nil
	}
	if strings.Contains(host, "*") {
		return fmt.Errorf("host %q: a wildcard is only allowed as *.domain", host)
	}
	if ipShape(host) {
		return fmt.Errorf("host %q: %w", host, ErrIP)
	}
	if !strings.Contains(host, ".") && host != "localhost" {
		return fmt.Errorf("host %q is a whole top-level domain", host)
	}
	if err := validateDNS(host); err != nil {
		return fmt.Errorf("host %q: %w", host, err)
	}
	return nil
}

// ipShape reports whether host is an IP, or a name the system resolver
// can still read as one. net.ParseIP misses a short address (127.1), an
// octal octet (0177.0.0.1, 10.0.0.010), extra numeric labels (1.2.3.4.5),
// and 0x-hex labels. A last label of only digits is the same shape, so a
// numeric wildcard suffix cannot pass as a domain.
func ipShape(host string) bool {
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil {
		return true
	}
	labels := strings.Split(host, ".")
	if allDigits(labels[len(labels)-1]) {
		return true
	}
	for _, label := range labels {
		if !allDigits(label) && !hexLabel(label) {
			return false
		}
	}
	return true
}

func allDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

func hexLabel(s string) bool {
	if len(s) < 3 || s[0] != '0' || (s[1] != 'x' && s[1] != 'X') {
		return false
	}
	for _, c := range s[2:] {
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'f':
		case c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

func validateDNS(name string) error {
	if len(name) > 253 {
		return errors.New("name is too long")
	}
	for _, label := range strings.Split(name, ".") {
		if !labelRE.MatchString(label) {
			return fmt.Errorf("invalid label %q", label)
		}
	}
	return nil
}

func validatePort(port string) error {
	if port == "" || len(port) > 5 || port[0] == '0' {
		return fmt.Errorf("port %q is invalid", port)
	}
	n := 0
	for _, c := range port {
		if c < '0' || c > '9' {
			return fmt.Errorf("port %q is invalid", port)
		}
		n = n*10 + int(c-'0')
	}
	if n < 1 || n > 65535 {
		return fmt.Errorf("port %q is invalid", port)
	}
	return nil
}

func splitHostPort(rule string) (host, port string, ok bool) {
	i := strings.LastIndex(rule, ":")
	if i <= 0 || i == len(rule)-1 {
		return "", "", false
	}
	return rule[:i], rule[i+1:], true
}
