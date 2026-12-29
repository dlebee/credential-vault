package rules

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/promptwords"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const stateVersion = 1

const (
	howInstall     = "At install"
	howValuePrefix = "Your value: "
	howBlockPrefix = "You blocked it, "
)

var placeholderRE = regexp.MustCompile(`\{\{([A-Za-z][A-Za-z0-9]*)\}\}`)

// fileState is one vault's rules file.
type fileState struct {
	Version int                     `json:"version"`
	Vault   string                  `json:"vault"`
	Plugins map[string]*pluginState `json:"plugins"`
	Rules   []storedRule            `json:"rules"`
	// MAC authenticates the file with the state key (core/statemac).
	MAC string `json:"mac,omitempty"`

	// expired are hosts whose manual claim ran out, left out when the file
	// was read. The next commit records them.
	expired []string
}

type pluginState struct {
	Variables map[string][]string `json:"variables,omitempty"`
	Manifest  manifest.Manifest   `json:"manifest"`
}

type storedRule struct {
	Host      string    `json:"host"`
	Vault     string    `json:"vault"`
	Kind      Kind      `json:"kind"`
	How       string    `json:"how"`
	Blocked   bool      `json:"blocked"`
	AddedAt   time.Time `json:"addedAt"`
	BlockedAt time.Time `json:"blockedAt,omitempty"`
	Sources   []source  `json:"sources,omitempty"`
}

// source is one claim on a rule: a plugin's, or the person's own (Manual,
// with no plugin). Several plugins can claim the same host. Kind on the
// stored rule is derived from these.
type source struct {
	Plugin   string `json:"plugin"`
	Kind     Kind   `json:"kind"`
	How      string `json:"how"`
	Variable string `json:"variable,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Via is the plugin whose integration listed the host (asked only).
	Via string `json:"via,omitempty"`
	// App is the paired app that asked for a manual rule, by the name it
	// had then, and AppID is its pairing's id. The id says whose rule it
	// is: a later pairing with the same name is another app. A record
	// from before the id was kept has only the name. ExpiresAt is when a
	// manual rule ends; zero means when it is removed.
	App       string    `json:"app,omitempty"`
	AppID     string    `json:"appID,omitempty"`
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
}

type classified struct {
	Host     string
	Kind     Kind
	How      string
	Variable string
}

type staticDiff struct {
	added       []string
	removed     []string
	removedText []string
}

func (p *pluginState) dynamic() bool {
	return p != nil && p.Manifest.NetworkRules != nil && p.Manifest.NetworkRules.Dynamic
}

func (p *pluginState) hasDaemon(name string) bool {
	if p == nil {
		return false
	}
	_, ok := p.Manifest.Daemons[name]
	return ok
}

func (p *pluginState) title() string {
	if p == nil || strings.TrimSpace(p.Manifest.Name) == "" {
		return ""
	}
	return p.Manifest.Name
}

// maxAskerName is how much of a plugin's display name a prompt shows.
const maxAskerName = 60

// asker is how a prompt names the plugin that asked. The display name is
// the plugin's own words and can change in an update, so it is cleaned,
// quoted and followed by the plugin id: “Azure CLI” (azure-cli). A plugin
// without a name, or whose name is its id, is named by the id alone.
func (p *pluginState) asker(id string) string {
	return promptwords.Label(p.title(), id, maxAskerName)
}

func (st *fileState) list() []Rule {
	out := make([]Rule, 0, len(st.Rules))
	for _, r := range st.Rules {
		out = append(out, st.view(r))
	}
	return out
}

func (st *fileState) index(host string) int {
	for i := range st.Rules {
		if st.Rules[i].Host == host {
			return i
		}
	}
	return -1
}

// view is the rule as callers see it. The end is shown only when nothing
// but the manual claim allows the host.
func (st *fileState) view(r storedRule) Rule {
	how := r.How
	if r.Blocked {
		when := r.BlockedAt
		if when.IsZero() {
			when = r.AddedAt
		}
		how = howBlockPrefix + formatWhen(when)
	}
	out := Rule{
		Host:    r.Host,
		Vault:   r.Vault,
		Plugins: r.plugins(),
		Kind:    r.Kind,
		Blocked: r.Blocked,
		AddedAt: r.AddedAt.UTC(),
		How:     how,
		Via:     r.via(),
	}
	for _, src := range r.Sources {
		if src.Kind == Manual {
			out.Manual, out.App, out.AppID, out.ExpiresAt = true, src.App, src.AppID, src.ExpiresAt
		}
	}
	for _, src := range r.Sources {
		if st.Plugins[src.Plugin] != nil {
			out.ExpiresAt = time.Time{}
		}
	}
	return out
}

func (r storedRule) via() []string {
	var out []string
	for _, s := range r.Sources {
		if s.Via != "" && !slices.Contains(out, s.Via) {
			out = append(out, s.Via)
		}
	}
	slices.Sort(out)
	return out
}

func (r storedRule) plugins() []string {
	seen := map[string]struct{}{}
	out := make([]string, 0, len(r.Sources))
	for _, src := range r.Sources {
		if src.Plugin == "" {
			continue
		}
		if _, ok := seen[src.Plugin]; ok {
			continue
		}
		seen[src.Plugin] = struct{}{}
		out = append(out, src.Plugin)
	}
	slices.Sort(out)
	return out
}

func (st *fileState) decide(plugin, daemon, host string, port int) Decision {
	// A vault shell is not a plugin: it has no daemons to check, and the
	// vault's rules apply to it as they do to everyone in the vault.
	if plugin != ShellPlugin {
		p := st.Plugins[plugin]
		if p == nil {
			return Decision{Allow: false, Reason: "plugin is not installed"}
		}
		if !p.hasDaemon(daemon) {
			return Decision{
				Allow:  false,
				Reason: fmt.Sprintf("daemon %q is not part of %s", daemon, plugin),
			}
		}
	}
	if ipShape(host) && !exactAddress(host) {
		return Decision{Allow: false, Reason: "IP addresses never match a name rule"}
	}
	matches := make([]storedRule, 0)
	for _, r := range st.Rules {
		if r.matches(host, port) {
			matches = append(matches, r)
		}
	}
	slices.SortFunc(matches, func(a, b storedRule) int {
		sa, sb := specificity(a.Host), specificity(b.Host)
		if sa != sb {
			return sb - sa
		}
		return strings.Compare(a.Host, b.Host)
	})
	for _, r := range matches {
		view := st.view(r)
		if r.Blocked {
			return Decision{Allow: false, Rule: rulePtr(view), Reason: "blocked by " + r.Host}
		}
		// Plugins define rules; the vault applies them. Any plugin's rule
		// lets every daemon in the vault connect, as long as a plugin that
		// claims it is still installed (an asked rule outlives its plugin
		// only so reinstalling does not ask again). A manual rule has no
		// plugin and applies until it ends or is removed.
		if st.claimedByInstalled(r) {
			return Decision{Allow: true, Rule: rulePtr(view), Reason: "allowed by " + r.Host}
		}
	}
	if ipShape(host) {
		return Decision{Allow: false, Reason: "IP addresses never match a name rule"}
	}
	return Decision{Allow: false, Reason: "no matching rule"}
}

func (st *fileState) claimedByInstalled(r storedRule) bool {
	for _, src := range r.Sources {
		if src.Kind == Manual || st.Plugins[src.Plugin] != nil {
			return true
		}
	}
	return false
}

func rulePtr(r Rule) *Rule {
	out := r
	out.Plugins = append([]string{}, r.Plugins...)
	return &out
}

func (st *fileState) addSource(host string, src source, at time.Time) {
	idx := st.index(host)
	if idx < 0 {
		st.Rules = append(st.Rules, storedRule{
			Host:    host,
			Vault:   st.Vault,
			Kind:    src.Kind,
			How:     src.How,
			AddedAt: at,
			Sources: []source{src},
		})
		return
	}
	st.Rules[idx].Sources = append(st.Rules[idx].Sources, src)
	if st.Rules[idx].AddedAt.IsZero() {
		st.Rules[idx].AddedAt = at
	}
}

// applyStatic replaces this plugin's fixed and variable claims with classed.
// Asked claims and other plugins are left in place. A blocked host with no
// claims left stays in the list.
func (st *fileState) applyStatic(plugin string, classed []classified, at time.Time) staticDiff {
	current := map[string]bool{}
	for i := range st.Rules {
		kept := make([]source, 0, len(st.Rules[i].Sources))
		had := false
		for _, src := range st.Rules[i].Sources {
			if src.Plugin == plugin && (src.Kind == Fixed || src.Kind == Variable) {
				had = true
				continue
			}
			kept = append(kept, src)
		}
		st.Rules[i].Sources = kept
		if had {
			current[st.Rules[i].Host] = true
		}
	}
	desired := make(map[string]classified, len(classed))
	for _, c := range classed {
		desired[c.Host] = c
	}
	var diff staticDiff
	for host, c := range desired {
		st.addSource(host, source{
			Plugin:   plugin,
			Kind:     c.Kind,
			How:      c.How,
			Variable: c.Variable,
		}, at)
		if !current[host] {
			diff.added = append(diff.added, host)
		}
	}
	for host := range current {
		if _, ok := desired[host]; ok {
			continue
		}
		diff.removed = append(diff.removed, host)
	}
	slices.Sort(diff.added)
	slices.Sort(diff.removed)
	diff.removedText = make([]string, len(diff.removed))
	for i, host := range diff.removed {
		diff.removedText[i] = st.removalText(host)
	}
	st.normalize()
	return diff
}

func (st *fileState) removalText(host string) string {
	idx := st.index(host)
	if idx < 0 {
		return host
	}
	r := st.Rules[idx]
	if len(r.Sources) == 0 && r.Blocked {
		return host + " (stays blocked)"
	}
	if len(r.Sources) > 0 {
		return host + " (stays in the vault)"
	}
	return host
}

func (st *fileState) addAsked(plugin, host, why, via, howName string, at time.Time) {
	src := source{
		Plugin: plugin,
		Kind:   Asked,
		How:    howName + ", " + formatWhen(at),
		Reason: why,
		Via:    via,
	}
	idx := st.index(host)
	if idx < 0 {
		st.addSource(host, src, at)
		return
	}
	for i, old := range st.Rules[idx].Sources {
		if old.Plugin == plugin && old.Kind == Asked {
			st.Rules[idx].Sources[i] = src
			st.normalize()
			return
		}
	}
	st.Rules[idx].Sources = append(st.Rules[idx].Sources, src)
	st.normalize()
}

// removePlugin drops the plugin record and its fixed and variable claims.
// Asked claims stay, so a later install does not ask for those hosts again.
// With forget those on addresses go: at a private address there can be
// something else by then.
// The returned hosts are the fixed and variable names that were dropped.
func (st *fileState) removePlugin(plugin string, forget bool) []string {
	delete(st.Plugins, plugin)
	var dropped []string
	for i := range st.Rules {
		kept := make([]source, 0, len(st.Rules[i].Sources))
		had := false
		for _, src := range st.Rules[i].Sources {
			if src.Plugin == plugin && (src.Kind == Fixed || src.Kind == Variable || forget && addressRule(st.Rules[i].Host)) {
				had = true
				continue
			}
			kept = append(kept, src)
		}
		st.Rules[i].Sources = kept
		if had {
			dropped = append(dropped, st.Rules[i].Host)
		}
	}
	slices.Sort(dropped)
	st.normalize()
	return dropped
}

// dropAsked removes plugin's asked claim on each host in hosts. A host
// another plugin also claims, or that is blocked, keeps its rule.
func (st *fileState) dropAsked(plugin string, hosts map[string]bool) []string {
	var dropped []string
	for i := range st.Rules {
		if !hosts[st.Rules[i].Host] {
			continue
		}
		kept := make([]source, 0, len(st.Rules[i].Sources))
		had := false
		for _, src := range st.Rules[i].Sources {
			if src.Plugin == plugin && src.Kind == Asked {
				had = true
				continue
			}
			kept = append(kept, src)
		}
		if had {
			st.Rules[i].Sources = kept
			dropped = append(dropped, st.Rules[i].Host)
		}
	}
	slices.Sort(dropped)
	st.normalize()
	return dropped
}

func (st *fileState) normalize() {
	if st.Plugins == nil {
		st.Plugins = map[string]*pluginState{}
	}
	for _, p := range st.Plugins {
		if p != nil && p.Variables == nil {
			p.Variables = map[string][]string{}
		}
	}
	kept := make([]storedRule, 0, len(st.Rules))
	for _, r := range st.Rules {
		if len(r.Sources) == 0 && !r.Blocked {
			continue
		}
		sortSources(r.Sources)
		if len(r.Sources) > 0 {
			r.Kind, r.How = summarize(r.Sources)
		}
		r.Vault = st.Vault
		r.AddedAt = r.AddedAt.UTC()
		if !r.BlockedAt.IsZero() {
			r.BlockedAt = r.BlockedAt.UTC()
		}
		kept = append(kept, r)
	}
	slices.SortFunc(kept, func(a, b storedRule) int {
		return strings.Compare(a.Host, b.Host)
	})
	st.Rules = kept
}

func sortSources(ss []source) {
	slices.SortFunc(ss, func(a, b source) int {
		if c := strings.Compare(a.Plugin, b.Plugin); c != 0 {
			return c
		}
		if c := strings.Compare(string(a.Kind), string(b.Kind)); c != 0 {
			return c
		}
		return strings.Compare(a.Variable, b.Variable)
	})
}

// summarize picks the kind the rules screen shows. A fixed claim wins,
// because a host listed in a manifest stays "fixed" when another plugin
// also reaches it from a variable. Otherwise a variable claim wins over
// an asked one, and an asked one over a manual one.
func summarize(sources []source) (Kind, string) {
	var fixedHow, varHow, askedHow, manualHow []string
	for _, src := range sources {
		switch src.Kind {
		case Fixed:
			fixedHow = appendUnique(fixedHow, src.How)
		case Variable:
			varHow = appendUnique(varHow, src.How)
		case Asked:
			askedHow = appendUnique(askedHow, src.How)
		case Manual:
			manualHow = appendUnique(manualHow, src.How)
		}
	}
	switch {
	case len(fixedHow) > 0:
		return Fixed, strings.Join(fixedHow, "; ")
	case len(varHow) > 0:
		return Variable, strings.Join(varHow, "; ")
	case len(askedHow) > 0:
		return Asked, strings.Join(askedHow, "; ")
	case len(manualHow) > 0:
		return Manual, strings.Join(manualHow, "; ")
	default:
		return "", ""
	}
}

func appendUnique(ss []string, v string) []string {
	if v == "" || slices.Contains(ss, v) {
		return ss
	}
	return append(ss, v)
}

func (st *fileState) validate() error {
	if st.Version != stateVersion {
		return fmt.Errorf("version %d is not supported", st.Version)
	}
	if err := checkVault(st.Vault); err != nil {
		return err
	}
	if st.Plugins == nil {
		return errors.New("plugins are missing")
	}
	for id, p := range st.Plugins {
		if p == nil {
			return fmt.Errorf("plugin %s is missing", id)
		}
		if err := p.Manifest.Validate(); err != nil {
			return fmt.Errorf("plugin %s: %w", id, err)
		}
		if p.Manifest.ID != id {
			return fmt.Errorf("plugin %s: manifest id is %s", id, p.Manifest.ID)
		}
		for name := range p.Variables {
			if _, ok := p.Manifest.Variables[name]; !ok {
				return fmt.Errorf("plugin %s: variable %s is not declared", id, name)
			}
		}
	}
	seenHost := map[string]struct{}{}
	for _, r := range st.Rules {
		if r.Vault != st.Vault {
			return fmt.Errorf("rule %s: vault is %s", r.Host, r.Vault)
		}
		canon, err := canonicalRule(r.Host)
		if err != nil {
			return fmt.Errorf("rule %s: %w", r.Host, err)
		}
		if addressRule(r.Host) && !addressClaims(r) {
			return fmt.Errorf("rule %s: %w", r.Host, ErrIP)
		}
		if canon != r.Host {
			return fmt.Errorf("rule %s is not canonical", r.Host)
		}
		if _, dup := seenHost[r.Host]; dup {
			return fmt.Errorf("duplicate rule %s", r.Host)
		}
		seenHost[r.Host] = struct{}{}
		if !r.Kind.Valid() {
			return fmt.Errorf("rule %s: kind %q is invalid", r.Host, r.Kind)
		}
		if r.AddedAt.IsZero() {
			return fmt.Errorf("rule %s: missing time", r.Host)
		}
		if r.Blocked && r.BlockedAt.IsZero() {
			return fmt.Errorf("rule %s: missing block time", r.Host)
		}
		if !r.Blocked && !r.BlockedAt.IsZero() {
			return fmt.Errorf("rule %s: block time set while unblocked", r.Host)
		}
		if len(r.Sources) == 0 && !r.Blocked {
			return fmt.Errorf("rule %s has no plugin", r.Host)
		}
		seenSrc := map[string]struct{}{}
		for _, src := range r.Sources {
			if src.Kind == Manual {
				if src.Plugin != "" {
					return fmt.Errorf("rule %s: a manual rule names plugin %s", r.Host, src.Plugin)
				}
			} else if err := checkID(src.Plugin); err != nil {
				return fmt.Errorf("rule %s: %w", r.Host, err)
			} else if src.App != "" || src.AppID != "" || !src.ExpiresAt.IsZero() {
				return fmt.Errorf("rule %s: only a manual rule has an app or an end", r.Host)
			}
			if !src.Kind.Valid() {
				return fmt.Errorf("rule %s: source kind %q is invalid", r.Host, src.Kind)
			}
			key := src.Plugin + "\x00" + string(src.Kind) + "\x00" + src.Variable
			if _, dup := seenSrc[key]; dup {
				return fmt.Errorf("rule %s: duplicate source %s", r.Host, src.Plugin)
			}
			seenSrc[key] = struct{}{}
			if src.Kind == Asked || src.Kind == Manual {
				continue
			}
			if _, ok := st.Plugins[src.Plugin]; !ok {
				return fmt.Errorf("rule %s: plugin %s is not installed", r.Host, src.Plugin)
			}
		}
	}
	return st.checkExpansion()
}

// checkExpansion refuses a file whose fixed and variable claims are not
// exactly what the stored manifests expand to. An edited allow does not load.
func (st *fileState) checkExpansion() error {
	for id, p := range st.Plugins {
		classed, err := classify(&p.Manifest, p.Variables)
		if err != nil {
			return fmt.Errorf("plugin %s: %w", id, err)
		}
		got := map[string]Kind{}
		for _, r := range st.Rules {
			for _, src := range r.Sources {
				if src.Plugin != id || (src.Kind != Fixed && src.Kind != Variable) {
					continue
				}
				if _, dup := got[r.Host]; dup {
					return fmt.Errorf("plugin %s: duplicate static rule %s", id, r.Host)
				}
				got[r.Host] = src.Kind
			}
		}
		if len(got) != len(classed) {
			return fmt.Errorf("plugin %s: stored rules do not match the manifest", id)
		}
		for _, c := range classed {
			kind, ok := got[c.Host]
			if !ok || kind != c.Kind {
				return fmt.Errorf("plugin %s: stored rules do not match the manifest", id)
			}
		}
	}
	return nil
}

func classify(m *manifest.Manifest, vars map[string][]string) ([]classified, error) {
	all, err := m.ExpandStaticRules(vars)
	if err != nil {
		return nil, err
	}
	want := map[string]struct{}{}
	for _, rule := range all {
		c, err := canonical(rule)
		if err != nil {
			return nil, err
		}
		if _, ok := want[c]; ok {
			return nil, fmt.Errorf("duplicate rule %s", c)
		}
		want[c] = struct{}{}
	}
	if m.NetworkRules == nil || len(m.NetworkRules.Static) == 0 {
		if len(want) != 0 {
			return nil, errors.New("internal: expanded rules without templates")
		}
		return nil, nil
	}
	seen := map[string]struct{}{}
	var out []classified
	for _, tmpl := range m.NetworkRules.Static {
		rows, err := expandOne(m, tmpl, vars)
		if err != nil {
			return nil, fmt.Errorf("template %q: %w", tmpl, err)
		}
		names := templateVars(m, tmpl)
		kind := Fixed
		how := howInstall
		variable := ""
		if len(names) > 0 {
			kind = Variable
			how = variableHow(m, names)
			variable = strings.Join(names, ",")
		}
		for _, row := range rows {
			c, err := canonical(row)
			if err != nil {
				return nil, err
			}
			if _, ok := seen[c]; ok {
				return nil, fmt.Errorf("duplicate rule %s", c)
			}
			seen[c] = struct{}{}
			out = append(out, classified{Host: c, Kind: kind, How: how, Variable: variable})
		}
	}
	if len(seen) != len(want) {
		return nil, errors.New("internal: expanded rules do not match templates")
	}
	for host := range want {
		if _, ok := seen[host]; !ok {
			return nil, fmt.Errorf("internal: missing %s", host)
		}
	}
	slices.SortFunc(out, func(a, b classified) int {
		return strings.Compare(a.Host, b.Host)
	})
	return out, nil
}

func expandOne(m *manifest.Manifest, tmpl string, vars map[string][]string) ([]string, error) {
	clone, err := cloneManifest(m)
	if err != nil {
		return nil, err
	}
	if clone.NetworkRules == nil {
		clone.NetworkRules = &manifest.NetworkRules{}
	}
	clone.NetworkRules.Static = []string{tmpl}
	return clone.ExpandStaticRules(vars)
}

func templateVars(m *manifest.Manifest, tmpl string) []string {
	matches := placeholderRE.FindAllStringSubmatch(tmpl, -1)
	seen := map[string]struct{}{}
	var names []string
	for _, g := range matches {
		name := g[1]
		if name == "plugin" || name == "vault" {
			continue
		}
		if m.Variables == nil {
			continue
		}
		if _, ok := m.Variables[name]; !ok {
			continue
		}
		if _, ok := seen[name]; ok {
			continue
		}
		seen[name] = struct{}{}
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func variableHow(m *manifest.Manifest, names []string) string {
	parts := make([]string, 0, len(names))
	for _, name := range names {
		desc := name
		if m != nil && m.Variables != nil {
			if d := strings.TrimSpace(m.Variables[name].Description); d != "" {
				desc = d
			}
		}
		parts = append(parts, desc)
	}
	return howValuePrefix + strings.Join(parts, ", ")
}

func formatWhen(t time.Time) string {
	return t.UTC().Format("2 Jan 2006 15:04 UTC")
}

func copyVars(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		out[k] = append([]string{}, v...)
	}
	return out
}

func sameValues(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func sameList(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func joinHosts(ss []string) string {
	return strings.Join(ss, ", ")
}
