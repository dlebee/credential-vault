package rules

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/core/audit"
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

// ShareAddresses lets plugin, one AddressPlugin, count on rules that from, the
// other one, asked for, without asking again: the engine calls it after an
// approval of its own that names both plugins. It opens nothing new. Every
// daemon of the vault can reach these hosts already; from now on they stay
// open when from signs out. It returns the hosts that are now plugin's too.
func (s *Store) ShareAddresses(vault, from, plugin, daemon string, hosts []string, reason string) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := checkVault(vault); err != nil {
		return nil, fmt.Errorf("rules: share: %w", err)
	}
	if !AddressPlugin(from) || !AddressPlugin(plugin) || from == plugin || len(hosts) == 0 || len(hosts) > 64 || strings.TrimSpace(reason) == "" {
		return nil, errors.New("rules: share: not for these plugins or hosts")
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return nil, err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return nil, err
	}
	if st.Plugins[from] == nil || st.Plugins[plugin] == nil {
		return nil, fmt.Errorf("rules: share: %w", ErrNotInstalled)
	}
	var added []string
	for _, raw := range hosts {
		canon, err := parseAskAddress(raw)
		if err != nil {
			return nil, fmt.Errorf("rules: share: %w", err)
		}
		host, p, _ := splitHostPort(canon)
		port, err := portNumber(p)
		if err != nil {
			return nil, fmt.Errorf("rules: share: %w", err)
		}
		if dec := st.decide(plugin, daemon, host, port); !dec.Allow {
			return nil, fmt.Errorf("rules: share %s: %s", canon, dec.Reason)
		}
		// What is allowed by a rule that is not from's, a person's own for
		// one, stays as it is.
		if st.asked(from, canon) && !st.asked(plugin, canon) && !slices.Contains(added, canon) {
			added = append(added, canon)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	for _, canon := range added {
		st.addAsked(plugin, canon, reason, from, s.howName(), now)
	}
	if err := s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventAsk,
		Fields: askFields(added, daemon, reason, from, ""),
	}); err != nil {
		return nil, err
	}
	return added, nil
}

// asked reports whether plugin asked for rule.
func (st *fileState) asked(plugin, rule string) bool {
	i := st.index(rule)
	return i >= 0 && slices.ContainsFunc(st.Rules[i].Sources, func(src source) bool { return src.Plugin == plugin && src.Kind == Asked })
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

// CleanAddress is host, a name or an IPv4 address with a port, as a rule has
// it. Anything that no AddressPlugin could ask for is an error.
func CleanAddress(hostport string) (string, error) { return parseAskAddress(hostport) }

// AllowAddresses is AskAddresses after an approval of the engine's own that
// named each of hosts: it asks nobody. A blocked host is refused. It returns
// the hosts that were not plugin's before.
func (s *Store) AllowAddresses(vault, plugin, daemon string, hosts []string, reason string) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := checkVault(vault); err != nil {
		return nil, fmt.Errorf("rules: allow: %w", err)
	}
	if !AddressPlugin(plugin) || len(hosts) == 0 || len(hosts) > 64 || strings.TrimSpace(reason) == "" {
		return nil, errors.New("rules: allow: not for this plugin or these hosts")
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return nil, err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return nil, err
	}
	if p := st.Plugins[plugin]; p == nil || !p.hasDaemon(daemon) || !p.dynamic() {
		return nil, fmt.Errorf("rules: allow %s: %w", plugin, ErrNotInstalled)
	}
	var added []string
	for _, raw := range hosts {
		canon, err := parseAskAddress(raw)
		if err != nil {
			return nil, fmt.Errorf("rules: allow: %w", err)
		}
		host, p, _ := splitHostPort(canon)
		port, err := portNumber(p)
		if err != nil {
			return nil, fmt.Errorf("rules: allow: %w", err)
		}
		if dec := st.decide(plugin, daemon, host, port); dec.Rule != nil && dec.Rule.Blocked {
			return nil, fmt.Errorf("rules: allow %s: %w", canon, ErrBlocked)
		}
		if !st.asked(plugin, canon) && !slices.Contains(added, canon) {
			added = append(added, canon)
		}
	}
	if len(added) == 0 {
		return nil, nil
	}
	now, err := s.now()
	if err != nil {
		return nil, err
	}
	for _, canon := range added {
		st.addAsked(plugin, canon, reason, "", s.howName(), now)
	}
	if err := s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventAsk,
		Fields: askFields(added, daemon, reason, "", ""),
	}); err != nil {
		return nil, err
	}
	return added, nil
}
