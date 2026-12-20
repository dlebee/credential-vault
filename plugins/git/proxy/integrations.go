package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"
)

// Calls Git accepts (cv/git). Plugins that sign in to git hosts, such as
// GitHub CLI and Azure CLI, answer them through the supervisor; the token
// travels daemon to daemon inside the vault and is never stored here.
const (
	callGitHosts      = "v1/git-hosts"
	callGitCredential = "v1/git-credential"
)

// How long answers are reused. A token with no expiry is asked again after
// tokenTTL, so a sign-out in the provider takes effect quickly.
const (
	hostsTTL    = 30 * time.Second
	tokenTTL    = 2 * time.Minute
	expirySlack = 2 * time.Minute
	askTimeout  = 20 * time.Second
)

type provider struct {
	Plugin string `json:"plugin"`
	Title  string `json:"title"`
}

// integrator reaches other plugins in the vault.
type integrator interface {
	Providers(ctx context.Context, call string) ([]provider, error)
	Call(ctx context.Context, to, call string, params, out any) error
}

// gitHosts is a provider's v1/git-hosts answer.
type gitHosts struct {
	SignedIn bool     `json:"signedIn"`
	Account  string   `json:"account,omitempty"`
	Hosts    []string `json:"hosts"`
	// URLs are extra remote URL prefixes to send to the vault, such as
	// Azure DevOps' https://ORG@dev.azure.com/ and https://org.visualstudio.com/.
	URLs []gitURL `json:"urls,omitempty"`
}

// gitURL is one remote URL prefix and the host it reaches.
type gitURL struct {
	Prefix string `json:"prefix"`
	Host   string `json:"host"`
}

// gitCredential is a provider's v1/git-credential answer.
type gitCredential struct {
	Username  string `json:"username"`
	Token     string `json:"token"`
	Scheme    string `json:"scheme"` // basic (default) or bearer
	ExpiresAt string `json:"expiresAt,omitempty"`
}

// served is one provider that signs in to a host.
type served struct {
	Plugin   string
	Title    string
	Account  string
	SignedIn bool
}

type cachedCred struct {
	cred  gitCredential
	until time.Time
}

// providers finds and caches which plugin serves which host.
type providers struct {
	integ integrator
	now   func() time.Time

	mu      sync.Mutex
	listed  []providerHosts
	listAt  time.Time
	creds   map[string]cachedCred // plugin + "\x00" + host
	pending map[string]*sync.Mutex
}

type providerHosts struct {
	p     provider
	hosts gitHosts
}

func newProviders(integ integrator, now func() time.Time) *providers {
	if now == nil {
		now = time.Now
	}
	return &providers{integ: integ, now: now, creds: map[string]cachedCred{}}
}

func (ps *providers) list(ctx context.Context) []providerHosts {
	if ps == nil || ps.integ == nil {
		return nil
	}
	ps.mu.Lock()
	if !ps.listAt.IsZero() && ps.now().Sub(ps.listAt) < hostsTTL {
		out := ps.listed
		ps.mu.Unlock()
		return out
	}
	ps.mu.Unlock()
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	list, err := ps.integ.Providers(ctx, callGitHosts)
	if err != nil {
		return nil
	}
	var out []providerHosts
	for _, p := range list {
		var h gitHosts
		if err := ps.integ.Call(ctx, p.Plugin, callGitHosts, nil, &h); err != nil {
			continue
		}
		out = append(out, providerHosts{p: p, hosts: h})
	}
	ps.mu.Lock()
	ps.listed, ps.listAt = out, ps.now()
	ps.mu.Unlock()
	return out
}

// forget drops cached answers, after a sign-in change or a 401.
func (ps *providers) forget(host string) {
	if ps == nil {
		return
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	ps.listAt = time.Time{}
	for k := range ps.creds {
		if host == "" || strings.HasSuffix(k, "\x00"+host) {
			delete(ps.creds, k)
		}
	}
}

// serving returns the provider whose hosts cover host: the first signed-in
// one, else the first signed out (so git can say who to sign in with).
func (ps *providers) serving(ctx context.Context, host string) (served, bool) {
	var out served
	found := false
	for _, ph := range ps.list(ctx) {
		for _, pat := range ph.hosts.Hosts {
			if !matchPattern(pat, host) {
				continue
			}
			s := served{Plugin: ph.p.Plugin, Title: ph.p.Title, Account: ph.hosts.Account, SignedIn: ph.hosts.SignedIn}
			if s.SignedIn {
				return s, true
			}
			if !found {
				out, found = s, true
			}
		}
	}
	return out, found
}

// providerIDs lists the plugins that provide git hosts, from the
// supervisor alone (no call to the providers, nothing leaves the vault).
func (ps *providers) providerIDs(ctx context.Context) ([]string, error) {
	if ps == nil || ps.integ == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	list, err := ps.integ.Providers(ctx, callGitHosts)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(list))
	for _, p := range list {
		ids = append(ids, p.Plugin)
	}
	return ids, nil
}

// hostEntries are the hosts providers serve that stored lacks, as Hosts
// entries (push denied until the person allows it). One entry per preset,
// so Azure DevOps' two patterns share a row.
func (ps *providers) hostEntries(ctx context.Context, stored []Host, only string) []Host {
	var out []Host
	index := map[string]int{}
	for _, ph := range ps.list(ctx) {
		if only != "" && ph.p.Plugin != only {
			continue
		}
		for _, pat := range ph.hosts.Hosts {
			pat = strings.ToLower(strings.TrimSpace(pat))
			if !validPattern(pat) || patternKnown(stored, pat) || patternKnown(out, pat) {
				continue
			}
			h, err := hostFromPattern(pat)
			if err != nil {
				continue
			}
			if i, ok := index[h.ID]; ok {
				out[i].Patterns = append(out[i].Patterns, pat)
				continue
			}
			if hostIDTaken(stored, h.ID) {
				continue
			}
			index[h.ID] = len(out)
			out = append(out, h)
		}
	}
	return out
}

func patternKnown(hosts []Host, pat string) bool {
	for _, h := range hosts {
		for _, p := range h.Patterns {
			if strings.EqualFold(p, pat) {
				return true
			}
		}
	}
	return false
}

func hostIDTaken(hosts []Host, id string) bool {
	for _, h := range hosts {
		if h.ID == id {
			return true
		}
	}
	return false
}

// credential asks the serving provider for host's credential.
func (ps *providers) credential(ctx context.Context, s served, host string) (gitCredential, error) {
	key := s.Plugin + "\x00" + host
	ps.mu.Lock()
	if c, ok := ps.creds[key]; ok && ps.now().Before(c.until) {
		ps.mu.Unlock()
		return c.cred, nil
	}
	if ps.pending == nil {
		ps.pending = map[string]*sync.Mutex{}
	}
	lock := ps.pending[key]
	if lock == nil {
		lock = &sync.Mutex{}
		ps.pending[key] = lock
	}
	ps.mu.Unlock()

	// One ask per host at a time: git opens several requests at once.
	lock.Lock()
	defer lock.Unlock()
	ps.mu.Lock()
	if c, ok := ps.creds[key]; ok && ps.now().Before(c.until) {
		ps.mu.Unlock()
		return c.cred, nil
	}
	ps.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, askTimeout)
	defer cancel()
	var c gitCredential
	if err := ps.integ.Call(ctx, s.Plugin, callGitCredential, map[string]string{"host": host}, &c); err != nil {
		return gitCredential{}, fmt.Errorf("%s: %w", s.Title, err)
	}
	if c.Token == "" {
		return gitCredential{}, fmt.Errorf("%s gave no token for %s", s.Title, host)
	}
	until := ps.now().Add(tokenTTL)
	if t, err := time.Parse(time.RFC3339, c.ExpiresAt); err == nil {
		if exp := t.Add(-expirySlack); exp.Before(until) {
			until = exp
		}
	}
	ps.mu.Lock()
	ps.creds[key] = cachedCred{cred: c, until: until}
	ps.mu.Unlock()
	return c, nil
}

// socketIntegrator talks to the supervisor on CV_INTEGRATION_SOCKET.
type socketIntegrator struct{ path string }

func (s socketIntegrator) roundTrip(ctx context.Context, req map[string]any, out any) error {
	if s.path == "" {
		return errors.New("no integration socket")
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", s.path)
	if err != nil {
		return err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(askTimeout))
	}
	req["id"] = 1
	raw, err := json.Marshal(req)
	if err != nil {
		return err
	}
	if _, err := c.Write(append(raw, '\n')); err != nil {
		return err
	}
	line, err := bufio.NewReaderSize(c, 64<<10).ReadBytes('\n')
	if err != nil {
		return err
	}
	var resp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(line, &resp); err != nil {
		return errors.New("integration answer is not JSON")
	}
	if resp.Error != nil {
		return errors.New(resp.Error.Message)
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(resp.Result, out)
}

func (s socketIntegrator) Providers(ctx context.Context, call string) ([]provider, error) {
	var out struct {
		Providers []provider `json:"providers"`
	}
	if err := s.roundTrip(ctx, map[string]any{"call": "providers", "for": call}, &out); err != nil {
		return nil, err
	}
	return out.Providers, nil
}

func (s socketIntegrator) Call(ctx context.Context, to, call string, params, out any) error {
	if params == nil {
		params = map[string]any{}
	}
	return s.roundTrip(ctx, map[string]any{"to": to, "call": call, "params": params}, out)
}

// effectiveHosts are the hosts Git serves: only the ones you added, from a
// plugin's source (Add a git source) or by hand. Nothing is added for you.
func effectiveHosts(_ context.Context, cfg *config) []Host {
	stored, _ := cfg.store.snapshot()
	return stored
}

// source is one plugin that can sign in to git hosts, for "Add a git
// source": the whole provider, never one repository.
type source struct {
	Plugin   string   `json:"plugin"`
	Title    string   `json:"title"`
	Account  string   `json:"account,omitempty"`
	SignedIn bool     `json:"signedIn"`
	Hosts    []string `json:"hosts"`
	// Ask are the hosts the vault is asked for (concrete names only: a
	// *.domain pattern cannot be asked; it is covered for tokens).
	Ask   []string `json:"ask"`
	Added bool     `json:"added"`
}

func (ps *providers) sources(ctx context.Context, stored []Host) []source {
	out := []source{}
	for _, ph := range ps.list(ctx) {
		s := source{Plugin: ph.p.Plugin, Title: ph.p.Title, Account: ph.hosts.Account, SignedIn: ph.hosts.SignedIn, Hosts: []string{}, Ask: []string{}}
		added := len(ph.hosts.Hosts) > 0
		for _, h := range ph.hosts.Hosts {
			h = strings.ToLower(strings.TrimSpace(h))
			if !validPattern(h) {
				continue
			}
			s.Hosts = append(s.Hosts, h)
			if !strings.HasPrefix(h, "*.") {
				s.Ask = append(s.Ask, h)
			}
			if !patternKnown(stored, h) {
				added = false
			}
		}
		// Concrete hosts behind the provider's URL forms (Azure DevOps
		// organizations: org.visualstudio.com), so adding the source asks
		// for them too: *.visualstudio.com itself cannot be asked.
		for _, u := range ph.hosts.URLs {
			h := strings.ToLower(strings.TrimSpace(u.Host))
			if !validPattern(h) || strings.HasPrefix(h, "*.") || slices.Contains(s.Ask, h) {
				continue
			}
			for _, pat := range s.Hosts {
				if matchPattern(pat, h) {
					s.Ask = append(s.Ask, h)
					break
				}
			}
		}
		s.Added = added
		out = append(out, s)
	}
	return out
}

// notifier writes notifications to the app on every control connection.
type notifier struct {
	mu    sync.Mutex
	conns map[*lineWriter]struct{}
}

type lineWriter struct {
	mu sync.Mutex
	c  net.Conn
}

func (w *lineWriter) write(line []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, err := w.c.Write(append(append([]byte(nil), line...), '\n'))
	return err
}

func (n *notifier) add(c net.Conn) *lineWriter {
	w := &lineWriter{c: c}
	if n == nil {
		return w
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.conns == nil {
		n.conns = map[*lineWriter]struct{}{}
	}
	n.conns[w] = struct{}{}
	return w
}

func (n *notifier) remove(w *lineWriter) {
	if n == nil {
		return
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.conns, w)
}

func (n *notifier) notify(method string) {
	if n == nil {
		return
	}
	line, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": map[string]any{}})
	n.mu.Lock()
	ws := make([]*lineWriter, 0, len(n.conns))
	for w := range n.conns {
		ws = append(ws, w)
	}
	n.mu.Unlock()
	for _, w := range ws {
		_ = w.write(line)
	}
}

// watchProviders notices a plugin that provides git hosts being added to
// or removed from the vault (it asks the supervisor only, so nothing leaves
// the vault and nothing is audited), drops cached answers, and tells Git's
// tab with hostsChanged so it rewrites git's config for the new hosts.
func watchProviders(ctx context.Context, cfg *config) {
	every := cfg.WatchEvery
	if every <= 0 {
		every = 10 * time.Second
	}
	last, err := cfg.providers.providerIDs(ctx)
	known := err == nil
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		ids, err := cfg.providers.providerIDs(ctx)
		if err != nil {
			continue
		}
		if known && strings.Join(ids, ",") == strings.Join(last, ",") {
			continue
		}
		last, known = ids, true
		cfg.providers.forget("")
		cfg.notes.notify("hostsChanged")
	}
}

// urlsFor are plugin's extra URL prefixes whose host one of patterns
// covers. The tab writes them as insteadOf rules (gitconfig checks each
// again before writing).
func (ps *providers) urlsFor(ctx context.Context, plugin string, patterns []string) []gitURL {
	var out []gitURL
	for _, ph := range ps.list(ctx) {
		if ph.p.Plugin != plugin {
			continue
		}
		for _, u := range ph.hosts.URLs {
			for _, p := range patterns {
				if matchPattern(p, u.Host) {
					out = append(out, u)
					break
				}
			}
		}
	}
	return out
}
