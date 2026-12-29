package rules

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Errors returned by Store methods, wrapped with context.
var (
	// ErrNotApproved means a biometric prompt finished without approval.
	// The vault was not changed.
	ErrNotApproved = errors.New("not approved")
	// ErrNotDynamic means the plugin's manifest does not set
	// networkRules.dynamic. Ask refuses it without a prompt.
	ErrNotDynamic = errors.New("plugin cannot ask for hosts")
	// ErrBlocked means a blocked rule matches the host. Ask refuses it
	// without a prompt.
	ErrBlocked = errors.New("host is blocked")
	// ErrNotInstalled means the vault has no such plugin.
	ErrNotInstalled = errors.New("plugin is not installed")
	// ErrInstalled means ApplyInstall was called for a plugin that is
	// already in the vault. Remove it first.
	ErrInstalled = errors.New("plugin is already installed")
	// ErrNoRule means Block or Unblock named a host that is not a rule.
	ErrNoRule = errors.New("no such rule")
	// ErrNotBlocked means Unblock was called for a rule that is not blocked.
	// No prompt is shown.
	ErrNotBlocked = errors.New("host is not blocked")
	// ErrIP means a rule or an ask used an IP address. That includes the
	// short, octal, and 0x-hex forms the system resolver accepts, and any
	// name whose last label is only digits. AskAddresses is the exception.
	ErrIP = errors.New("IP addresses are refused in rules")
	// ErrConflict means the approved variable change no longer matches the
	// vault, because the vault changed while the prompt was up. Nothing
	// from that call was written.
	ErrConflict = errors.New("vault changed while waiting for approval")
	// ErrUnknownDaemon means the daemon is not declared by the plugin.
	ErrUnknownDaemon = errors.New("daemon is not part of the plugin")
	// ErrNotManual means only plugins claim the rule, so it can be blocked
	// but not removed.
	ErrNotManual = errors.New("only a rule you added can be removed")
)

// Kind is how a rule was added.
type Kind string

const (
	// Fixed means the host is written in the manifest and was approved
	// at install.
	Fixed Kind = "fixed"
	// Variable means the host came from a variable the user set, such as
	// the git hosts list. The rules screen calls this "your value".
	Variable Kind = "variable"
	// Asked means the host was approved on its own with Touch ID.
	Asked Kind = "asked"
	// Manual means the person added the host themselves, or approved a
	// paired app's request for it. No plugin owns it, and it may end.
	Manual Kind = "manual"
)

// Valid reports whether k is one of the kinds above.
func (k Kind) Valid() bool {
	switch k {
	case Fixed, Variable, Asked, Manual:
		return true
	default:
		return false
	}
}

// Audit event kinds. Fields carry the host and the plugin. They do not
// carry secrets.
const (
	EventInstall  = "rules.install"
	EventAsk      = "rules.ask"
	EventBlock    = "rules.block"
	EventUnblock  = "rules.unblock"
	EventVariable = "rules.variable"
	EventRemove   = "rules.remove"
	EventRefresh  = "rules.refresh"
	EventDrop     = "rules.drop"
	EventAdd      = "rules.add"
	EventDelete   = "rules.delete"
	EventExpire   = "rules.expire"
)

// Rule is one host a vault may reach, or a host the user has blocked.
type Rule struct {
	// Host is host:port or *.domain:port, stored in lowercase.
	Host string `json:"host"`
	// Vault is the vault this rule belongs to.
	Vault string `json:"vault"`
	// Plugins are the plugin ids that listed this host or asked for it.
	// The rules screen shows each plugin's display name.
	Plugins []string `json:"plugins"`
	// Kind is how the host was added. When several plugins claim it, a
	// fixed claim is shown ahead of a variable claim, and a variable
	// claim ahead of an asked one.
	Kind Kind `json:"kind"`
	// Blocked means the host is refused and will not be asked about again
	// until Unblock. The rules screen shows this instead of Kind.
	Blocked bool `json:"blocked"`
	// AddedAt is when the rule was first added, in UTC.
	AddedAt time.Time `json:"addedAt"`
	// How describes how the rule was added. While Blocked is set it
	// describes the block instead, which is what the rules screen shows.
	How string `json:"how"`
	// Via are the plugins whose integration listed this host for an
	// asked rule, such as azure-cli for an AKS cluster Kubernetes added.
	Via []string `json:"via,omitempty"`
	// Manual means the person added the host (see Add), whether or not a
	// plugin lists it too. App is the paired app that asked, if one did.
	Manual bool   `json:"manual,omitempty"`
	App    string `json:"app,omitempty"`
	// AppID is the id of the pairing that asked. Empty for a rule from
	// before ids were kept, which only has the name.
	AppID string `json:"appID,omitempty"`
	// ExpiresAt is when the host stops being allowed. Zero means no end.
	ExpiresAt time.Time `json:"expiresAt,omitzero"`
	// Asked is set only on the rule Add returns: true when the person was
	// shown an approval and gave it, false when the host was already
	// allowed and nothing was asked.
	Asked bool `json:"-"`
}

// Decision is the answer to an egress check.
type Decision struct {
	// Allow is true when the connection may proceed.
	Allow bool `json:"allow"`
	// Rule is the rule that decided the answer. It is nil when no rule matched.
	Rule *Rule `json:"rule,omitempty"`
	// Reason is a short explanation, such as "allowed by github.com:443"
	// or "blocked by *.example.com:443".
	Reason string `json:"reason"`
}

// LogFunc returns the open audit log for a vault.
//
// Return the same *audit.Log for a given vault for as long as the Store
// uses it. Two Logs on one directory are not safe; see core/audit.
type LogFunc func(vault string) (*audit.Log, error)

// Option configures a Store.
type Option func(*Store) error

// WithClock sets the clock used for AddedAt and for block times.
// A nil clock is rejected. The clock may be called with the store lock held
// and must not call back into the store.
func WithClock(now func() time.Time) Option {
	return func(s *Store) error {
		if now == nil {
			return errors.New("rules: nil clock")
		}
		s.clock = now
		return nil
	}
}

// WithKeys authenticates every rules file with the state keyring: each
// write carries a MAC and each load checks it (core/statemac).
func WithKeys(k *statemac.Keyring) Option {
	return func(s *Store) error {
		s.keys = k
		return nil
	}
}

// WithReviewer sets the app's window that lists a long address list in
// full before one Touch ID (see AskMany). Without one, or when it reports
// prompt.ErrUnavailable, a long list is asked in parts.
// WithApproverName names the unlock method that approves asked hosts (the
// installation's default asked method), for the How column.
func WithApproverName(name func() string) Option {
	return func(s *Store) error {
		s.approverName = name
		return nil
	}
}

func WithReviewer(r prompt.HostReviewer) Option {
	return func(s *Store) error {
		if r == nil {
			return errors.New("rules: nil reviewer")
		}
		s.reviewer = r
		return nil
	}
}

// Store is the network rules of every vault under one directory.
//
// A Store is safe for concurrent use. Methods that ask for Touch ID do
// not hold the lock while the prompt is up, so a callback may call List,
// Allowed, Block, ApplyInstall, or RemovePlugin. It must not call Ask,
// Unblock, or SetVariable: those prompt again.
type Store struct {
	mu       sync.Mutex
	dir      string
	approver biometric.Approver
	logs     LogFunc
	clock    func() time.Time
	keys     *statemac.Keyring
	reviewer prompt.HostReviewer
	// approverName names the unlock method that approves asked hosts, for
	// the How column ("Mac password, 21 Dec 02:40"). Nil keeps "Touch ID".
	approverName func() string
}

// howName is the method name written in How for an asked host.
func (s *Store) howName() string {
	if s.approverName == nil {
		return "Touch ID"
	}
	if n := s.approverName(); n != "" {
		return n
	}
	return "Approved"
}

type hold struct {
	s      *Store
	locked bool
}

func (s *Store) hold() *hold {
	s.mu.Lock()
	return &hold{s: s, locked: true}
}

func (h *hold) unlock() {
	if h != nil && h.locked {
		h.s.mu.Unlock()
		h.locked = false
	}
}

func (h *hold) lock() {
	if h != nil && !h.locked {
		h.s.mu.Lock()
		h.locked = true
	}
}

// Open opens the rules directory, creating it if needed.
//
// dir holds one JSON file per vault, named <vault>.json, mode 0600.
// approver is used by Ask, Unblock, and SetVariable. logs is called on
// every change. A nil approver, a nil logs function, or an empty directory
// is rejected.
func Open(dir string, approver biometric.Approver, logs LogFunc, opts ...Option) (*Store, error) {
	if strings.TrimSpace(dir) == "" {
		return nil, errors.New("rules: open: directory is empty")
	}
	if approver == nil {
		return nil, errors.New("rules: open: nil approver")
	}
	if logs == nil {
		return nil, errors.New("rules: open: nil audit log")
	}
	s := &Store{
		dir:      dir,
		approver: approver,
		logs:     logs,
		clock:    time.Now,
	}
	for _, opt := range opts {
		if opt == nil {
			return nil, errors.New("rules: open: nil option")
		}
		if err := opt(s); err != nil {
			return nil, err
		}
	}
	info, err := os.Stat(dir)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, fmt.Errorf("rules: open: mkdir %s: %w", dir, err)
		}
	case err != nil:
		return nil, fmt.Errorf("rules: open: %s: %w", dir, err)
	case !info.IsDir():
		return nil, fmt.Errorf("rules: open: %s is not a directory", dir)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("rules: open: chmod %s: %w", dir, err)
	}
	return s, nil
}

func (s *Store) ready() error {
	if s == nil {
		return errors.New("rules: nil store")
	}
	return nil
}

func (s *Store) now() (time.Time, error) {
	t := s.clock()
	if t.IsZero() {
		return time.Time{}, errors.New("rules: clock returned the zero time")
	}
	return t.UTC(), nil
}

// ShellPlugin is the egress identity of a vault shell. It is reserved: no
// plugin may be installed under this id.
const ShellPlugin = "cv-shell"

// ApplyInstall adds the plugin's fixed and variable rules.
//
// vars maps each declared variable to the user's values and is passed to
// Manifest.ExpandStaticRules. A template that uses a variable becomes a
// variable rule; any other static template becomes a fixed rule. This call
// does not prompt: the installer already got approval. A second install of
// the same plugin is ErrInstalled.
func (s *Store) ApplyInstall(vault string, m *manifest.Manifest, vars map[string][]string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: install: %w", err)
	}
	if m == nil {
		return errors.New("rules: install: nil manifest")
	}
	if m.ID == ShellPlugin {
		return fmt.Errorf("rules: install: plugin id %s is reserved", ShellPlugin)
	}
	clone, err := cloneManifest(m)
	if err != nil {
		return fmt.Errorf("rules: install: %w", err)
	}
	classed, err := classify(clone, vars)
	if err != nil {
		return fmt.Errorf("rules: install: %w", err)
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	if _, ok := st.Plugins[clone.ID]; ok {
		return fmt.Errorf("rules: install %s: %w", clone.ID, ErrInstalled)
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	st.Plugins[clone.ID] = &pluginState{
		Variables: copyVars(vars),
		Manifest:  *clone,
	}
	diff := st.applyStatic(clone.ID, classed, now)
	dynamic := "false"
	if st.Plugins[clone.ID].dynamic() {
		dynamic = "true"
	}
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: clone.ID,
		Kind:   EventInstall,
		Fields: map[string]string{
			"plugin":  clone.ID,
			"dynamic": dynamic,
			"hosts":   joinHosts(diff.added),
		},
	})
}

// Ask approves one new host for a dynamic plugin.
//
// The plugin must be installed and its manifest must set
// networkRules.dynamic. Otherwise Ask returns ErrNotDynamic and does not
// prompt. A host that matches a blocked rule returns ErrBlocked and does
// not prompt. A host the plugin may already reach returns that rule and
// does not prompt. host is a concrete name or name:port; a missing port
// means 443. Wildcards and IP addresses are refused. reason is the
// plugin's explanation: the approval shows it after the app's own
// sentence, in quotes, as the plugin's words.
//
// On approval the host is stored as an asked rule. A cancelled, timed-out,
// or unavailable prompt returns ErrNotApproved and writes nothing.
func (s *Store) Ask(ctx context.Context, vault, plugin, daemon, host, reason string) (Rule, error) {
	if err := s.ready(); err != nil {
		return Rule{}, err
	}
	if ctx == nil {
		return Rule{}, errors.New("rules: ask: nil context")
	}
	if err := checkVault(vault); err != nil {
		return Rule{}, fmt.Errorf("rules: ask: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return Rule{}, fmt.Errorf("rules: ask: plugin: %w", err)
	}
	if err := checkID(daemon); err != nil {
		return Rule{}, fmt.Errorf("rules: ask: daemon: %w", err)
	}
	if strings.TrimSpace(reason) == "" {
		return Rule{}, errors.New("rules: ask: reason is empty")
	}
	canon, err := parseAsk(host)
	if err != nil {
		return Rule{}, fmt.Errorf("rules: ask: %w", err)
	}
	destHost, destPort, ok := splitHostPort(canon)
	if !ok {
		return Rule{}, fmt.Errorf("rules: ask: %q must be host:port", canon)
	}
	port, err := portNumber(destPort)
	if err != nil {
		return Rule{}, fmt.Errorf("rules: ask: %w", err)
	}

	// Changes are MACed with the state key (core/statemac); an open vault
	// has it already, so this asks nothing then.
	if err := s.needKey(ctx, vault, saveReason(vault)); err != nil {
		return Rule{}, err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return Rule{}, err
	}
	p := st.Plugins[plugin]
	if p == nil {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotInstalled)
	}
	if !p.hasDaemon(daemon) {
		return Rule{}, fmt.Errorf("rules: ask %s: daemon %q: %w", plugin, daemon, ErrUnknownDaemon)
	}
	if !p.dynamic() {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotDynamic)
	}
	d := st.decide(plugin, daemon, destHost, port)
	if d.Allow {
		return *d.Rule, nil
	}
	if d.Rule != nil && d.Rule.Blocked {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", canon, ErrBlocked)
	}
	// The same text as AskMany for one address: the app's sentence, then
	// the plugin's reason in quotes as its own words.
	prompts, err := askPrompts(p.asker(plugin), vault, []string{canon}, nil, reason)
	if err != nil {
		return Rule{}, err
	}
	why := prompts[0].text
	h.unlock()
	if err := s.approve(ctx, vault, why); err != nil {
		return Rule{}, err
	}
	h.lock()

	st, err = s.load(vault)
	if err != nil {
		return Rule{}, err
	}
	p = st.Plugins[plugin]
	if p == nil {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotInstalled)
	}
	if !p.dynamic() {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotDynamic)
	}
	d = st.decide(plugin, daemon, destHost, port)
	if d.Allow {
		return *d.Rule, nil
	}
	if d.Rule != nil && d.Rule.Blocked {
		return Rule{}, fmt.Errorf("rules: ask %s: %w", canon, ErrBlocked)
	}
	now, err := s.now()
	if err != nil {
		return Rule{}, err
	}
	st.addAsked(plugin, canon, reason, "", s.howName(), now)
	if err := s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventAsk,
		Fields: map[string]string{
			"host":   canon,
			"daemon": daemon,
			"reason": reason,
		},
	}); err != nil {
		return Rule{}, err
	}
	idx := st.index(canon)
	if idx < 0 {
		return Rule{}, fmt.Errorf("rules: ask %s: rule was not stored", canon)
	}
	return st.view(st.Rules[idx]), nil
}

// Block refuses a rule. The rule stays in the list and is not asked about
// again. Blocking does not prompt: it only narrows what the vault may reach.
// Blocking a rule that is already blocked does nothing. The host is the
// rule's own host:port, not a destination that merely matches it.
func (s *Store) Block(vault, host string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: block: %w", err)
	}
	canon, err := canonicalRule(host)
	if err != nil {
		return fmt.Errorf("rules: block: %w", err)
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	idx := st.index(canon)
	if idx < 0 && addressRule(canon) {
		return fmt.Errorf("rules: block %s: %w", canon, ErrIP)
	}
	if idx < 0 {
		return fmt.Errorf("rules: block %s: %w", canon, ErrNoRule)
	}
	if st.Rules[idx].Blocked {
		return nil
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	st.Rules[idx].Blocked = true
	st.Rules[idx].BlockedAt = now
	plugins := joinHosts(st.Rules[idx].plugins())
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: solePlugin(st.Rules[idx]),
		Kind:   EventBlock,
		Fields: map[string]string{
			"host":    canon,
			"plugins": plugins,
		},
	})
}

// Unblock clears a block after a fresh Touch ID approval.
//
// A missing rule is ErrNoRule and does not prompt. A rule that is not
// blocked is ErrNotBlocked and does not prompt. A prompt that is not
// approved returns ErrNotApproved and leaves the block in place.
func (s *Store) Unblock(ctx context.Context, vault, host string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if ctx == nil {
		return errors.New("rules: unblock: nil context")
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: unblock: %w", err)
	}
	canon, err := canonicalRule(host)
	if err != nil {
		return fmt.Errorf("rules: unblock: %w", err)
	}
	if err := s.needKey(ctx, vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	idx := st.index(canon)
	if idx < 0 && addressRule(canon) {
		return fmt.Errorf("rules: unblock %s: %w", canon, ErrIP)
	}
	if idx < 0 {
		return fmt.Errorf("rules: unblock %s: %w", canon, ErrNoRule)
	}
	if !st.Rules[idx].Blocked {
		return fmt.Errorf("rules: unblock %s: %w", canon, ErrNotBlocked)
	}
	why := fmt.Sprintf("Let vault %s reach %s again (unblock)", vault, canon)
	if err := checkReason(why); err != nil {
		return err
	}
	h.unlock()
	if err := s.approve(ctx, vault, why); err != nil {
		return err
	}
	h.lock()

	st, err = s.load(vault)
	if err != nil {
		return err
	}
	idx = st.index(canon)
	if idx < 0 {
		return fmt.Errorf("rules: unblock %s: %w", canon, ErrNoRule)
	}
	if !st.Rules[idx].Blocked {
		return nil
	}
	st.Rules[idx].Blocked = false
	st.Rules[idx].BlockedAt = time.Time{}
	plugins := joinHosts(st.Rules[idx].plugins())
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: solePlugin(st.Rules[idx]),
		Kind:   EventUnblock,
		Fields: map[string]string{
			"host":    canon,
			"plugins": plugins,
		},
	})
}

// SetVariable changes one variable and recomputes the plugin's variable rules.
//
// The new values are checked by Manifest.ExpandStaticRules before any
// prompt. The Touch ID sentence names the hosts the change adds and
// removes. A value list equal to the stored list returns without a prompt.
// A prompt that is not approved leaves the variable and the rules as they
// were. A blocked host that the new value no longer lists stays blocked.
// Fixed rules of other plugins are not removed.
func (s *Store) SetVariable(ctx context.Context, vault, plugin, name string, values []string) error {
	if err := s.ready(); err != nil {
		return err
	}
	if ctx == nil {
		return errors.New("rules: variable: nil context")
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: variable: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return fmt.Errorf("rules: variable: plugin: %w", err)
	}
	if name == "" {
		return errors.New("rules: variable: name is empty")
	}
	nextValues := append([]string{}, values...)
	if err := s.needKey(ctx, vault, saveReason(vault)); err != nil {
		return err
	}

	h := s.hold()
	defer h.unlock()
	prepared, err := s.prepareVariable(vault, plugin, name, nextValues)
	if err != nil {
		return err
	}
	if prepared.same {
		return nil
	}
	if err := checkReason(prepared.reason); err != nil {
		return err
	}
	h.unlock()
	if err := s.approve(ctx, vault, prepared.reason); err != nil {
		return err
	}
	h.lock()

	again, err := s.prepareVariable(vault, plugin, name, nextValues)
	if err != nil {
		return err
	}
	if again.same {
		return nil
	}
	if !sameList(prepared.added, again.added) || !sameList(prepared.removed, again.removed) {
		return fmt.Errorf("rules: variable %s: %w", name, ErrConflict)
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	st := again.state
	st.Plugins[plugin].Variables = again.vars
	st.applyStatic(plugin, again.classed, now)
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventVariable,
		Fields: map[string]string{
			"variable": name,
			"values":   joinHosts(nextValues),
			"added":    joinHosts(again.added),
			"removed":  joinHosts(again.removed),
		},
	})
}

type variablePlan struct {
	state   *fileState
	vars    map[string][]string
	classed []classified
	added   []string
	removed []string
	reason  string
	same    bool
}

func (s *Store) prepareVariable(vault, plugin, name string, values []string) (variablePlan, error) {
	st, err := s.load(vault)
	if err != nil {
		return variablePlan{}, err
	}
	p := st.Plugins[plugin]
	if p == nil {
		return variablePlan{}, fmt.Errorf("rules: variable %s: %w", plugin, ErrNotInstalled)
	}
	if _, ok := p.Manifest.Variables[name]; !ok {
		return variablePlan{}, fmt.Errorf("rules: variable %q is not declared by %s", name, plugin)
	}
	vars := copyVars(p.Variables)
	if sameValues(vars[name], values) {
		return variablePlan{same: true}, nil
	}
	vars[name] = append([]string{}, values...)
	classed, err := classify(&p.Manifest, vars)
	if err != nil {
		return variablePlan{}, fmt.Errorf("rules: variable %s: %w", name, err)
	}
	cp, err := st.clone()
	if err != nil {
		return variablePlan{}, fmt.Errorf("rules: variable %s: %w", name, err)
	}
	// The copy is discarded. The timestamp is only stored on rules the
	// real apply creates after approval.
	diff := cp.applyStatic(plugin, classed, time.Unix(0, 0).UTC())
	reason := variableReason(p.asker(plugin), name, vault, diff.added, diff.removedText)
	return variablePlan{
		state:   st,
		vars:    vars,
		classed: classed,
		added:   diff.added,
		removed: diff.removed,
		reason:  reason,
	}, nil
}

// RemovePlugin drops the plugin and its fixed and variable rules.
//
// Asked rules stay, including the plugin id on them, so installing the
// plugin again does not ask for those hosts a second time. Those on
// addresses go. A blocked host
// with no plugin left also stays blocked. There is no call that deletes a
// single rule.
func (s *Store) RemovePlugin(vault, plugin string) error {
	return s.removePlugin(vault, plugin, true)
}

// ReplacePlugin is RemovePlugin for a plugin whose next version is installed
// right after: the addresses it asked for stay too.
func (s *Store) ReplacePlugin(vault, plugin string) error {
	return s.removePlugin(vault, plugin, false)
}

func (s *Store) removePlugin(vault, plugin string, forget bool) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: remove: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return fmt.Errorf("rules: remove: plugin: %w", err)
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	if _, ok := st.Plugins[plugin]; !ok {
		return fmt.Errorf("rules: remove %s: %w", plugin, ErrNotInstalled)
	}
	dropped := st.removePlugin(plugin, forget)
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventRemove,
		Fields: map[string]string{
			"plugin":  plugin,
			"removed": joinHosts(dropped),
		},
	})
}

// DropAsked removes hosts plugin asked for, when it no longer needs them
// (Kubernetes dropping a removed cluster's address). Taking access away
// needs no Touch ID. Only the plugin's own asked claims go: fixed and
// variable hosts, other plugins' claims and blocks stay. It returns the
// hosts dropped; nothing is written when there are none.
func (s *Store) DropAsked(vault, plugin string, hosts []string) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := checkVault(vault); err != nil {
		return nil, fmt.Errorf("rules: drop: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return nil, fmt.Errorf("rules: drop: plugin: %w", err)
	}
	want := map[string]bool{}
	for _, raw := range hosts {
		canon, err := parseAskAddress(raw)
		if err != nil {
			return nil, fmt.Errorf("rules: drop: %w", err)
		}
		want[canon] = true
	}
	if len(want) == 0 {
		return nil, nil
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
	if _, ok := st.Plugins[plugin]; !ok {
		return nil, fmt.Errorf("rules: drop %s: %w", plugin, ErrNotInstalled)
	}
	dropped := st.dropAsked(plugin, want)
	if len(dropped) == 0 {
		return nil, nil
	}
	if err := s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: plugin,
		Kind:   EventDrop,
		Fields: map[string]string{"plugin": plugin, "removed": joinHosts(dropped)},
	}); err != nil {
		return nil, err
	}
	return dropped, nil
}

// Allowed reports whether plugin's daemon may connect to host on port.
//
// Invalid vault, plugin, daemon, host, or port values return an error.
// A plugin that is not installed, a daemon the plugin did not declare, an
// IP address, a blocked match, and a host with no matching rule are
// decisions with Allow false. The most specific matching rule wins: an
// exact name beats a wildcard, and a longer wildcard beats a shorter one.
// A blocked rule denies the connection even when a less specific rule
// would allow it. Rules belong to the vault: a rule any plugin brought
// lets every daemon in the vault connect. plugin and daemon are the names
// the connection gave for itself from inside the vault; they are checked
// to be an installed plugin and one of its daemons, and decide nothing
// else.
func (s *Store) Allowed(vault, plugin, daemon, host string, port int) (Decision, error) {
	if err := s.ready(); err != nil {
		return Decision{}, err
	}
	if err := checkVault(vault); err != nil {
		return Decision{}, fmt.Errorf("rules: allowed: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return Decision{}, fmt.Errorf("rules: allowed: plugin: %w", err)
	}
	if err := checkID(daemon); err != nil {
		return Decision{}, fmt.Errorf("rules: allowed: daemon: %w", err)
	}
	if err := checkDest(host); err != nil {
		return Decision{}, fmt.Errorf("rules: allowed: %w", err)
	}
	if err := checkPort(port); err != nil {
		return Decision{}, fmt.Errorf("rules: allowed: %w", err)
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return Decision{}, err
	}
	return st.decide(plugin, daemon, host, port), nil
}

// List returns the vault's rules, sorted by host.
//
// A vault with no file yet returns an empty list. The slice and each
// rule's plugin list are copies.
func (s *Store) List(vault string) ([]Rule, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if err := checkVault(vault); err != nil {
		return nil, fmt.Errorf("rules: list: %w", err)
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if errors.Is(err, statemac.ErrNoKey) {
		// Shown only: the file is checked before it decides anything.
		st, err = s.loadAs(vault, false)
	}
	if err != nil {
		return nil, err
	}
	return st.list(), nil
}

func (s *Store) approve(ctx context.Context, vault, reason string) error {
	if err := checkReason(reason); err != nil {
		return err
	}
	res, err := s.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return fmt.Errorf("rules: approval: %w", err)
	}
	if res != biometric.Approved {
		return fmt.Errorf("rules: approval: %s: %w", res, ErrNotApproved)
	}
	return nil
}

func checkReason(reason string) error {
	if err := (biometric.Request{Reason: reason}).Validate(); err != nil {
		return fmt.Errorf("rules: approval text: %w", err)
	}
	return nil
}

func variableReason(pluginName, varName, vault string, added, removed []string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Change %s variable %s in vault %s.", pluginName, varName, vault)
	if len(added) == 0 && len(removed) == 0 {
		b.WriteString(" Network rules stay the same.")
		return b.String()
	}
	if len(added) > 0 {
		b.WriteString(" The vault may then reach ")
		b.WriteString(joinHosts(added))
		b.WriteString(".")
	}
	if len(removed) > 0 {
		fmt.Fprintf(&b, " %s no longer needs ", pluginName)
		b.WriteString(joinHosts(removed))
		b.WriteString(".")
	}
	return b.String()
}

func solePlugin(r storedRule) string {
	plugins := r.plugins()
	if len(plugins) == 1 {
		return plugins[0]
	}
	return ""
}

func portNumber(port string) (int, error) {
	if err := validatePort(port); err != nil {
		return 0, err
	}
	n := 0
	for _, c := range port {
		n = n*10 + int(c-'0')
	}
	return n, nil
}

// Refresh re-applies an installed plugin's fixed and variable hosts from
// m, the manifest now installed (for example after a development build
// replaced the plugin's files). Hosts the user approved (asked rules),
// blocks and the plugin's values are kept. Nothing is written when the
// hosts did not change. It does not prompt: it is for the app's own
// plugin refresh, never for a plugin the user has not installed.
func (s *Store) Refresh(vault string, m *manifest.Manifest) error {
	if err := s.ready(); err != nil {
		return err
	}
	if err := checkVault(vault); err != nil {
		return fmt.Errorf("rules: refresh: %w", err)
	}
	if m == nil {
		return errors.New("rules: refresh: nil manifest")
	}
	clone, err := cloneManifest(m)
	if err != nil {
		return fmt.Errorf("rules: refresh: %w", err)
	}
	if err := s.needKey(context.Background(), vault, saveReason(vault)); err != nil {
		return err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return err
	}
	p, ok := st.Plugins[clone.ID]
	if !ok {
		return fmt.Errorf("rules: refresh %s: %w", clone.ID, ErrNotInstalled)
	}
	// Values for variables the new manifest no longer declares go.
	varsChanged := false
	for name := range p.Variables {
		if _, ok := clone.Variables[name]; !ok {
			delete(p.Variables, name)
			varsChanged = true
		}
	}
	classed, err := classify(clone, p.Variables)
	if err != nil {
		return fmt.Errorf("rules: refresh: %w", err)
	}
	now, err := s.now()
	if err != nil {
		return err
	}
	// The stored manifest is what other checks read (which integrations
	// a plugin provides, for example), so a changed manifest is saved even
	// when its hosts are the same.
	oldRaw, _ := json.Marshal(p.Manifest)
	p.Manifest = *clone
	newRaw, _ := json.Marshal(p.Manifest)
	diff := st.applyStatic(clone.ID, classed, now)
	if len(diff.added) == 0 && len(diff.removed) == 0 && bytes.Equal(oldRaw, newRaw) && !varsChanged {
		return nil
	}
	fields := map[string]string{
		"plugin":  clone.ID,
		"added":   joinHosts(diff.added),
		"removed": joinHosts(diff.removed),
	}
	if !bytes.Equal(oldRaw, newRaw) {
		fields["manifest"] = "updated"
	}
	return s.commit(vault, st, audit.Entry{
		Vault:  vault,
		Plugin: clone.ID,
		Kind:   EventRefresh,
		Fields: fields,
	})
}

// AskMany approves several new hosts for a dynamic plugin with Touch ID.
// Hosts the plugin may already reach are skipped; a blocked host, or one
// too long to show in a prompt, fails the whole call before any prompt.
// An empty list, or every host already allowed, does not prompt.
//
// Every address is shown before it is allowed:
//   - A list that fits in one Touch ID text with the plugin's reason is
//     asked there, naming every address.
//   - A longer list is shown in full in the reviewer window (see
//     WithReviewer) with the plugin's reason labeled as its words and a
//     fingerprint of the list. Cancel there adds nothing and asks no
//     Touch ID. After Continue, one Touch ID names the plugin, the vault,
//     the count and the same fingerprint; approving it adds exactly the
//     reviewed list, re-checked, with one audit entry naming every host.
//   - Without a reviewer, or when it cannot show the window, the list is
//     split into parts whose Touch ID text names their addresses, asked
//     one after another. Each approved part adds only its own addresses.
//     When a part is refused or fails, the asking stops: the hosts of the
//     parts approved before it stay added and are returned together with
//     the error.
//
// It returns the hosts that were added.
//
// via optionally names, per host, the plugin whose integration listed it
// (Kubernetes adding a cluster Azure CLI listed). Each must be installed
// in the vault and provide an integration to plugin; the prompt and the
// rule then say so.
func (s *Store) AskMany(ctx context.Context, vault, plugin, daemon string, hosts []string, reason string, via map[string]string) ([]string, error) {
	return s.askMany(ctx, vault, plugin, daemon, hosts, reason, via, parseAsk)
}

// askMany is AskMany with the hosts it takes left to parse.
func (s *Store) askMany(ctx context.Context, vault, plugin, daemon string, hosts []string, reason string, via map[string]string, parse func(string) (string, error)) ([]string, error) {
	if err := s.ready(); err != nil {
		return nil, err
	}
	if ctx == nil {
		return nil, errors.New("rules: ask: nil context")
	}
	if err := checkVault(vault); err != nil {
		return nil, fmt.Errorf("rules: ask: %w", err)
	}
	if err := checkID(plugin); err != nil {
		return nil, fmt.Errorf("rules: ask: plugin: %w", err)
	}
	if err := checkID(daemon); err != nil {
		return nil, fmt.Errorf("rules: ask: daemon: %w", err)
	}
	if strings.TrimSpace(reason) == "" {
		return nil, errors.New("rules: ask: reason is empty")
	}
	if len(hosts) > 64 {
		return nil, errors.New("rules: ask: more than 64 hosts")
	}
	type dest struct {
		canon, host string
		port        int
	}
	var dests []dest
	seen := map[string]bool{}
	for _, raw := range hosts {
		canon, err := parse(raw)
		if err != nil {
			return nil, fmt.Errorf("rules: ask: %w", err)
		}
		if seen[canon] {
			continue
		}
		seen[canon] = true
		h, p, ok := splitHostPort(canon)
		if !ok {
			return nil, fmt.Errorf("rules: ask: %q must be host:port", canon)
		}
		port, err := portNumber(p)
		if err != nil {
			return nil, fmt.Errorf("rules: ask: %w", err)
		}
		dests = append(dests, dest{canon: canon, host: h, port: port})
	}
	viaOf := map[string]string{}
	for raw, from := range via {
		canon, err := parse(raw)
		if err != nil {
			return nil, fmt.Errorf("rules: ask: via: %w", err)
		}
		if err := checkID(from); err != nil {
			return nil, fmt.Errorf("rules: ask: via: %w", err)
		}
		viaOf[canon] = from
	}
	// pending returns which of hosts are still to approve, after the
	// plugin checks.
	pending := func(st *fileState, hosts []string) ([]string, error) {
		p := st.Plugins[plugin]
		if p == nil {
			return nil, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotInstalled)
		}
		for _, from := range viaOf {
			if !providesTo(st.Plugins[from], p) {
				return nil, fmt.Errorf("rules: ask %s: %s provides no integration to it", plugin, from)
			}
		}
		if !p.hasDaemon(daemon) {
			return nil, fmt.Errorf("rules: ask %s: daemon %q: %w", plugin, daemon, ErrUnknownDaemon)
		}
		if !p.dynamic() {
			return nil, fmt.Errorf("rules: ask %s: %w", plugin, ErrNotDynamic)
		}
		want := map[string]bool{}
		for _, h := range hosts {
			want[h] = true
		}
		var out []string
		for _, d := range dests {
			if hosts != nil && !want[d.canon] {
				continue
			}
			dec := st.decide(plugin, daemon, d.host, d.port)
			if dec.Allow && !st.onlyTheOthers(plugin, d.canon) {
				continue
			}
			if dec.Rule != nil && dec.Rule.Blocked {
				return nil, fmt.Errorf("rules: ask %s: %w", d.canon, ErrBlocked)
			}
			out = append(out, d.canon)
		}
		return out, nil
	}

	// Changes are MACed with the state key (core/statemac); an open vault
	// has it already, so this asks nothing then.
	if err := s.needKey(ctx, vault, saveReason(vault)); err != nil {
		return nil, err
	}
	h := s.hold()
	defer h.unlock()
	st, err := s.load(vault)
	if err != nil {
		return nil, err
	}
	todo, err := pending(st, nil)
	if err != nil || len(todo) == 0 {
		return nil, err
	}
	// Every address is named before it is allowed. A list that fits in
	// one Touch ID text is asked there. A longer one is shown in full in
	// the app's own review window, then one Touch ID names its count and
	// fingerprint. Without that window, the list is asked in parts that
	// each name their addresses.
	title := st.Plugins[plugin].asker(plugin)
	listed := func(hs []string) string { return listedBy(st, hs, viaOf) }
	var prompts []askPrompt
	fingerprint := ""
	if one, ok := askOnePrompt(title, vault, todo, listed, reason); ok {
		prompts = []askPrompt{one}
	} else if s.reviewer != nil {
		review := hostReview(title, vault, todo, listed, reason)
		h.unlock()
		err := s.reviewer.ReviewHosts(ctx, review)
		h.lock()
		switch {
		case err == nil:
			text := reviewedText(title, vault, len(todo), review.Fingerprint)
			if err := checkReason(text); err != nil {
				return nil, err
			}
			prompts = []askPrompt{{hosts: todo, text: text}}
			fingerprint = review.Fingerprint
		case errors.Is(err, prompt.ErrCancelled):
			return nil, fmt.Errorf("rules: ask: address list cancelled: %w", ErrNotApproved)
		case !errors.Is(err, prompt.ErrUnavailable):
			return nil, fmt.Errorf("rules: ask: address list: %w", err)
		}
	}
	if prompts == nil {
		prompts, err = askPrompts(title, vault, todo, listed, reason)
		if err != nil {
			return nil, err
		}
	}

	var added []string
	for _, pr := range prompts {
		h.unlock()
		err := s.approve(ctx, vault, pr.text)
		h.lock()
		if err != nil {
			return added, err
		}
		st, err := s.load(vault)
		if err != nil {
			return added, err
		}
		// Only this prompt's addresses, and only those still new.
		got, err := pending(st, pr.hosts)
		if err != nil {
			return added, err
		}
		if len(got) == 0 {
			continue
		}
		now, err := s.now()
		if err != nil {
			return added, err
		}
		for _, canon := range got {
			st.addAsked(plugin, canon, reason, viaOf[canon], s.howName(), now)
		}
		if err := s.commit(vault, st, audit.Entry{
			Vault:  vault,
			Plugin: plugin,
			Kind:   EventAsk,
			Fields: askFields(got, daemon, reason, viaList(got, viaOf), fingerprint),
		}); err != nil {
			return added, err
		}
		added = append(added, got...)
	}
	return added, nil
}

// providesTo reports whether from's manifest provides an integration to
// the plugin to, under to's namespace.
func providesTo(from, to *pluginState) bool {
	if from == nil || to == nil || from.Manifest.Integrations == nil {
		return false
	}
	p, ok := from.Manifest.Integrations.Provides[to.Manifest.ID]
	return ok && p.Name == to.Manifest.Namespace()
}

// viaList is the distinct via plugins of hosts, sorted, comma separated.
func viaList(hosts []string, viaOf map[string]string) string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		if v := viaOf[h]; v != "" && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	sort.Strings(out)
	return strings.Join(out, ", ")
}

// listedBy is " (listed by Azure CLI)" for the Touch ID prompt, or "".
func listedBy(st *fileState, hosts []string, viaOf map[string]string) string {
	ids := viaList(hosts, viaOf)
	if ids == "" {
		return ""
	}
	var names []string
	for _, id := range strings.Split(ids, ", ") {
		names = append(names, st.Plugins[id].asker(id))
	}
	return " (listed by " + strings.Join(names, ", ") + ")"
}
