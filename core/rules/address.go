package rules

import (
	"context"
	"net/netip"
	"strings"
)

// AddressPlugin is the one plugin that may ask for an IP address. A Kevaso
// cluster is normally reached at its hosts' addresses and pins its own CA, so
// there is no name to ask for. The engine calls AskAddresses only for the
// official plugin of this id.
//
// Such a rule is one IPv4 address and one port, in plain dotted form. It
// never matches a name, and a name rule never matches an address. Everything
// else that adds rules (manifests, variables, other plugins, the person, a
// paired app) still refuses addresses with ErrIP.
const AddressPlugin = "kevaso"

// exactAddress reports whether host is an IPv4 address a rule may name:
// plain dotted form, and not loopback, link-local, multicast, reserved or
// unspecified. A private address is one a person may have a cluster on.
func exactAddress(host string) bool {
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() || a.String() != host {
		return false
	}
	b := a.As4()
	return b[0] != 0 && b[0] < 224 && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// addressRule reports whether rule, a host:port, names an address.
func addressRule(rule string) bool {
	host, _, ok := splitHostPort(rule)
	return ok && exactAddress(host)
}

// canonicalRule is canonical for a rule that may name an address.
func canonicalRule(hostport string) (string, error) {
	if host, port, ok := splitHostPort(hostport); ok && exactAddress(host) {
		if err := validatePort(port); err != nil {
			return "", err
		}
		return hostport, nil
	}
	return canonical(hostport)
}

// parseAskAddress is parseAsk that also takes an address.
func parseAskAddress(host string) (string, error) {
	if exactAddress(host) {
		host += ":443"
	}
	if addressRule(host) {
		return canonicalRule(host)
	}
	return parseAsk(host)
}

// addressClaims reports whether r may stand: only AddressPlugin, by asking,
// brings a rule for an address.
func addressClaims(r storedRule) bool {
	for _, src := range r.Sources {
		if src.Plugin != AddressPlugin || src.Kind != Asked {
			return false
		}
	}
	return true
}

// AskAddresses is AskMany for hosts that may be IPv4 addresses. Every address
// is named in the approval like any other host. The caller makes sure that it
// is the official AddressPlugin that asks.
func (s *Store) AskAddresses(ctx context.Context, vault, daemon string, hosts []string, reason string) ([]string, error) {
	return s.askMany(ctx, vault, AddressPlugin, daemon, hosts, reason, nil, parseAskAddress)
}

// matches reports whether the stored rule covers host and port.
func (r storedRule) matches(host string, port int) bool {
	if addressRule(r.Host) {
		h, p, _ := splitHostPort(r.Host)
		n, err := portNumber(p)
		return err == nil && h == strings.ToLower(host) && n == port
	}
	return Match(r.Host, host, port)
}
