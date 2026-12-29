package rules

import (
	"context"
	"net/netip"
	"strings"
)

// AddressPlugin reports whether plugin may ask for an IP address: only the two
// Kevaso plugins may. A Kevaso cluster is normally reached at its hosts'
// addresses and pins its own CA, so there is no name to ask for. The engine
// calls AskAddresses only for the official plugins of these ids.
//
// Such a rule is one IPv4 address and one port, in plain dotted form. It
// never matches a name, and a name rule never matches an address. Everything
// else that adds rules (manifests, variables, other plugins, the person, a
// paired app) still refuses addresses with ErrIP.
func AddressPlugin(plugin string) bool { return plugin == "kevaso" || plugin == "kevaso-admin" }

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

// addressClaims reports whether r may stand: only an AddressPlugin, by asking,
// brings a rule for an address.
func addressClaims(r storedRule) bool {
	for _, src := range r.Sources {
		if !AddressPlugin(src.Plugin) || src.Kind != Asked {
			return false
		}
	}
	return true
}

// onlyTheOthers reports whether rule is there because the other Kevaso plugin
// asked for it, and plugin, a Kevaso plugin too, did not. It then asks like the
// first one: the person approves each sign-in, and signing out of one does not
// close the address for the other.
func (st *fileState) onlyTheOthers(plugin, rule string) bool {
	i := st.index(rule)
	if i < 0 || !AddressPlugin(plugin) {
		return false
	}
	other := false
	for _, src := range st.Rules[i].Sources {
		if src.Plugin == plugin {
			return false
		}
		other = other || AddressPlugin(src.Plugin) && src.Kind == Asked
	}
	return other
}

// AskAddresses is AskMany for hosts that may be IPv4 addresses. Every address
// is named in the approval like any other host. The caller makes sure that it
// is an official AddressPlugin that asks.
func (s *Store) AskAddresses(ctx context.Context, vault, plugin, daemon string, hosts []string, reason string) ([]string, error) {
	return s.askMany(ctx, vault, plugin, daemon, hosts, reason, nil, parseAskAddress)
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
