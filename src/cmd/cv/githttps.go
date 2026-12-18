package main

// Git over HTTPS through a vault (lab e13). For each vault whose Git plugin
// has HTTPS on, a plain-HTTP listener on 127.0.0.1 (a stable port per
// vault) forwards git's smart-HTTP requests over vsock to the vault's git
// proxy, which adds the token. Git on the Mac only holds a random local
// access token (X-CV-Token, sent through http.extraHeader), which works only
// here and only while the vault is unlocked.
//
// Files in ~/.cv/git (the app shows the one-line include; it never edits
// ~/.gitconfig itself):
//
//	<vault>.gitconfig        https://<host>/ rules + header: include it for a folder (includeIf)
//	<vault>-alias.gitconfig  vault-github: alias + header: include it globally, then clone vault-github:owner/repo
//	active.gitconfig         https://<host>/ rules of unlocked vaults with "global" on; emptied on
//	                         lock and on engine start, so locked falls back to your own git login
//
// Alias rules stay out of active.gitconfig: with no rule, "vault-github:x"
// would become an SSH host (e13 G4). Nothing here ever answers 401 (G2).

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/gitproxy"
	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/core/vault"
)

func gitDir() string               { return filepath.Join(vault.Home(), "git") }
func activeGitPath() string        { return filepath.Join(gitDir(), "active.gitconfig") }
func vaultGitPath(n string) string { return filepath.Join(gitDir(), n+".gitconfig") }
func aliasGitPath(n string) string { return filepath.Join(gitDir(), n+"-alias.gitconfig") }

func gitPort(name string) int {
	h := fnv.New32a()
	h.Write([]byte("git:" + name))
	return 42000 + int(h.Sum32()%900)
}

func gitLocalToken(name string) (string, error) {
	p := filepath.Join(vault.Home(), "vaults", name, "git.token")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return strings.TrimSpace(string(b)), nil
	}
	b := make([]byte, 24)
	rand.Read(b)
	t := "cv_" + hex.EncodeToString(b)
	return t, os.WriteFile(p, []byte(t), 0o600)
}

// gitServer is one vault's local git listener.
type gitServer struct {
	e     *engine
	name  string
	token string
	port  int
	srv   *http.Server
	tr    *http.Transport
}

func (e *engine) startGit(name string) (*gitServer, error) {
	if gs, ok := e.git[name]; ok {
		return gs, nil
	}
	tok, err := gitLocalToken(name)
	if err != nil {
		return nil, err
	}
	var ln net.Listener
	port := gitPort(name)
	for i := 0; i < 50; i++ {
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port+i)); err == nil {
			port += i
			break
		}
	}
	if err != nil {
		return nil, err
	}
	gs := &gitServer{e: e, name: name, token: tok, port: port}
	gs.tr = &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			e.mu.Lock()
			v, ok := e.vms[name]
			e.mu.Unlock()
			if !ok {
				return nil, errLocked
			}
			return v.GitHTTP()
		},
		MaxConnsPerHost:     16, // vsock connections are scarce (lab e12 G1)
		MaxIdleConnsPerHost: 4,
		IdleConnTimeout:     30 * time.Second,
		DisableCompression:  true,
	}
	gs.srv = &http.Server{Handler: gs, ReadHeaderTimeout: 30 * time.Second}
	go gs.srv.Serve(ln)
	e.git[name] = gs
	return gs, nil
}

func (gs *gitServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CV-Token")), []byte(gs.token)) != 1 {
		gitproxy.Text(w, http.StatusForbidden, "credential-vault: missing or wrong access token (is the git config from credential-vault included?)")
		return
	}
	r.Header.Del("X-CV-Token")
	r.Header.Del("Authorization")
	gs.e.mu.Lock()
	_, open := gs.e.vms[gs.name]
	gs.e.mu.Unlock()
	if !open {
		gitproxy.Text(w, http.StatusServiceUnavailable, fmt.Sprintf("credential-vault: vault %q is locked. Unlock it in the credential-vault app, then try again.", gs.name))
		return
	}
	rp := &httputil.ReverseProxy{
		Transport:     gs.tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host = "http", "vault"
			pr.Out.Host = r.Host // the vault rewrites LFS hrefs back to this listener
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			gitproxy.Text(w, http.StatusBadGateway, "credential-vault: the vault didn't answer: "+err.Error())
		},
	}
	rp.ServeHTTP(w, r)
}

// gitHostsOf is the vault's HTTPS host entries, if git over HTTPS is on,
// filled from their presets (entries from before presets included).
func gitHostsOf(s vault.Status) []vault.GitHost {
	if !has(s.Providers, "git") {
		return nil
	}
	g := s.GitOf()
	if !g.HTTPS {
		return nil
	}
	var out []vault.GitHost
	for _, h := range g.Hosts {
		if n, err := normalizeGitHost(h); err == nil {
			out = append(out, n)
		}
	}
	return out
}

// gitRules are the hosts git over HTTPS needs the vault to reach: each
// entry's patterns ("*.x" rules match as runner.Match reads them).
func gitRules(s vault.Status) []runner.Rule {
	var out []runner.Rule
	for _, h := range gitHostsOf(s) {
		var targets []string
		for _, p := range h.HostPatterns() {
			if u, ok := h.Upstreams[p]; ok {
				p = u
			} else if h.URL != "" && p == h.Host {
				p = h.URL
			}
			targets = append(targets, p)
		}
		for _, u := range h.Upstreams {
			targets = append(targets, u)
		}
		seen := map[string]bool{}
		for _, t := range targets {
			if pu, err := url.Parse(t); err == nil && pu.Host != "" {
				t = pu.Host
			}
			if !strings.Contains(t, ":") {
				t += ":443"
			}
			if seen[t] {
				continue
			}
			seen[t] = true
			out = append(out, runner.Rule{Host: t, Reason: "git over HTTPS (" + presetName(h) + "; the vault adds its token)", From: "Git"})
		}
	}
	return out
}

// syncGit opens or closes the local git listeners and rewrites the static
// files to match the vaults. Callers hold e.mu.
func (e *engine) syncGit(list []vault.Status) {
	want := map[string]vault.Status{}
	for _, s := range list {
		if len(gitHostsOf(s)) > 0 {
			want[s.Name] = s
		}
	}
	for name, gs := range e.git {
		if _, ok := want[name]; !ok {
			gs.srv.Close()
			gs.tr.CloseIdleConnections()
			delete(e.git, name)
			os.Remove(vaultGitPath(name))
			os.Remove(aliasGitPath(name))
		}
	}
	names := make([]string, 0, len(want))
	for n := range want {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		gs, err := e.startGit(name)
		if err != nil {
			continue
		}
		s := want[name]
		os.MkdirAll(gitDir(), 0o700)
		writeAtomic(vaultGitPath(name), gitSnippet(gs, gitHostsOf(s), false, fmt.Sprintf("Vault %q: git remotes on these hosts go through the vault (include it for a folder).", name)))
		writeAtomic(aliasGitPath(name), gitSnippet(gs, gitHostsOf(s), true, fmt.Sprintf("Vault %q: remotes written as vault-github:owner/repo always go through the vault.", name)))
	}
	e.writeActiveGit(list)
}

func gitSnippet(gs *gitServer, hosts []vault.GitHost, alias bool, title string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Written by credential-vault. %s\n", title)
	for _, h := range hosts {
		if alias {
			for _, a := range aliasesOf(h) {
				fmt.Fprintf(&b, "[url \"http://127.0.0.1:%d/%s\"]\n\tinsteadOf = %s\n", gs.port, a.Path, a.Alias)
			}
			continue
		}
		for _, p := range routedHosts(h) {
			if isWildcard(p) {
				fmt.Fprintf(&b, "# %s: hosts matching it go through the vault only by alias (git can't rewrite a wildcard)\n", p)
				continue
			}
			fmt.Fprintf(&b, "[url \"http://127.0.0.1:%d/%s/\"]\n\tinsteadOf = https://%s/\n", gs.port, p, p)
		}
	}
	fmt.Fprintf(&b, "[http \"http://127.0.0.1:%d/\"]\n\textraHeader = X-CV-Token: %s\n", gs.port, gs.token)
	return b.String()
}

// writeActiveGit fills active.gitconfig with the unlocked vaults that have
// "global" on. Two vaults claiming one host: the first by name wins and the
// other is left out (git would silently pick one otherwise). Holds e.mu.
func (e *engine) writeActiveGit(list []vault.Status) {
	var b strings.Builder
	claimed := map[string]string{}
	for _, s := range list {
		if _, open := e.vms[s.Name]; !open || !s.GitOf().Global {
			continue
		}
		gs, ok := e.git[s.Name]
		if !ok {
			continue
		}
		fmt.Fprintf(&b, "# Vault %q is unlocked: its git hosts go through it. Emptied when it locks.\n", s.Name)
		for _, h := range gitHostsOf(s) {
			for _, p := range routedHosts(h) {
				if isWildcard(p) {
					continue // reachable by alias only
				}
				if other, dup := claimed[p]; dup {
					fmt.Fprintf(&b, "# %s is also claimed by vault %q; left out here.\n", p, other)
					continue
				}
				claimed[p] = s.Name
				fmt.Fprintf(&b, "[url \"http://127.0.0.1:%d/%s/\"]\n\tinsteadOf = https://%s/\n", gs.port, p, p)
			}
		}
		fmt.Fprintf(&b, "[http \"http://127.0.0.1:%d/\"]\n\textraHeader = X-CV-Token: %s\n", gs.port, gs.token)
	}
	s := b.String()
	if s == "" {
		s = "# credential-vault: no vault is unlocked with git routing on.\n"
	}
	old, rerr := os.ReadFile(activeGitPath())
	if rerr == nil && string(old) == s {
		return
	}
	os.MkdirAll(gitDir(), 0o700)
	hadRoutes := strings.Contains(string(old), "insteadOf")
	if err := writeAtomic(activeGitPath(), s); err == nil && (hadRoutes || len(claimed) > 0) {
		state := "emptied"
		if len(claimed) > 0 {
			hosts := make([]string, 0, len(claimed))
			for h := range claimed {
				hosts = append(hosts, h)
			}
			sort.Strings(hosts)
			state = "routes " + strings.Join(hosts, ",")
		}
		record(e.log, "vault.git", "", nil, map[string]string{"event": "active.gitconfig " + state})
	}
}

// shq quotes s for a POSIX shell.
func shq(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

func writeAtomic(p, s string) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// pushGitHosts sends the vault its HTTPS hosts. Holds no lock.
func pushGitHosts(v runner.Vault, s vault.Status) error {
	m := map[string]gitproxy.Host{}
	for _, h := range gitHostsOf(s) {
		m[h.Host] = gitproxy.Host{URL: h.URL, Push: h.Push, Token: h.Token, Patterns: h.HostPatterns(),
			User: gitUser(h), TokenKey: tokenKey(h), Upstreams: h.Upstreams, Bearer: h.Token == "az"}
	}
	b, _ := json.Marshal(m)
	out, err := v.Admin("git-https\n" + string(b))
	if err == nil && !strings.HasPrefix(out, "ok") {
		err = errors.New(strings.TrimSpace(strings.TrimPrefix(out, "error ")))
	}
	return err
}

// gitState is the Git tab's view.
type gitState struct {
	vault.Git
	Port    int               `json:"port,omitempty"`
	Include map[string]string `json:"include,omitempty"` // global, alias, and folder:<path> -> one line to run
	Alias   string            `json:"alias,omitempty"`   // e.g. vault-github:
	Active  bool              `json:"active,omitempty"`  // routes through active.gitconfig now
	Entries []gitEntryView    `json:"entries,omitempty"` // the host entries, with aliases and token setup
	Presets []gitPreset       `json:"presets"`           // what "Add git host" offers
}

func (e *engine) gitStateOf(s vault.Status) gitState {
	st := gitState{Git: s.GitOf(), Presets: gitPresets}
	st.Hosts = nil
	for _, h := range gitHostsOf(s) {
		st.Entries = append(st.Entries, entryView(h))
		h.URL, h.Upstreams = "", nil
		st.Hosts = append(st.Hosts, h)
	}
	e.mu.Lock()
	gs, ok := e.git[s.Name]
	_, open := e.vms[s.Name]
	e.mu.Unlock()
	if !ok {
		return st
	}
	st.Port = gs.port
	st.Active = open && st.Global
	st.Include = map[string]string{
		"global": "git config --global --add include.path " + shq(activeGitPath()),
		"alias":  "git config --global --add include.path " + shq(aliasGitPath(s.Name)),
	}
	for _, f := range st.Folders {
		st.Include["folder:"+f] = "git config --global --add " + shq("includeIf.gitdir:"+strings.TrimSuffix(f, "/")+"/.path") + " " + shq(vaultGitPath(s.Name))
	}
	if len(st.Entries) > 0 {
		st.Alias = st.Entries[0].Aliases[0].Alias
	}
	return st
}

func statusOf(name string) (vault.Status, bool) {
	list, _ := vault.List()
	for _, s := range list {
		if s.Name == name {
			return s, true
		}
	}
	return vault.Status{}, false
}

// gitGet answers the Git tab.
func (e *engine) gitGet(req request) response {
	res := response{ID: req.ID}
	s, ok := statusOf(req.Vault)
	if !ok {
		res.Error, res.Kind = fmt.Sprintf("no vault named %q", req.Vault), "error"
		return res
	}
	st := e.gitStateOf(s)
	res.OK, res.Git = true, &st
	return res
}

// gitHostCheck answers the "Add git host" sheet before Touch ID: the entry
// as it would be added, with exactly the hosts that would get its token.
func (e *engine) gitHostCheck(req request) response {
	res := response{ID: req.ID}
	if req.Git == nil || len(req.Git.Hosts) != 1 {
		res.Error, res.Kind = "no git host", "error"
		return res
	}
	h, err := normalizeGitHost(req.Git.Hosts[0])
	if err != nil {
		res.Error, res.Kind = err.Error(), "error"
		return res
	}
	v := entryView(h)
	res.OK, res.Git = true, &gitState{Entries: []gitEntryView{v}, Presets: gitPresets}
	return res
}

// gitSet changes the Git plugin's setup (SSH, HTTPS host entries, scope).
func (e *engine) gitSet(req request) response {
	res := response{ID: req.ID}
	fail := func(err error) response {
		record(e.log, "vault.git", req.Vault, err, map[string]string{"event": "setup changed"})
		res.Error, res.Kind = err.Error(), kindOf(err)
		return res
	}
	if req.Git == nil {
		return fail(errors.New("no git setup"))
	}
	g := *req.Git
	providers, ok := providersOf(req.Vault)
	if !ok || !has(providers, "git") {
		return fail(errors.New("add the Git plugin to this vault first"))
	}
	seen := map[string]bool{}
	var hosts []string
	for i, h := range g.Hosts {
		if (h.URL != "" || len(h.Upstreams) > 0) && testGitUpstreams == nil {
			return fail(errors.New("custom git URLs are for tests only"))
		}
		n, err := normalizeGitHost(h)
		if err != nil {
			return fail(err)
		}
		if seen[n.Host] {
			return fail(fmt.Errorf("%s is already a git host in this vault", n.Host))
		}
		seen[n.Host] = true
		n.URL, n.Upstreams = h.URL, h.Upstreams
		for host, u := range testGitUpstreams {
			if host == n.Host {
				n.URL = u
			} else if (gitproxy.Host{Patterns: n.Patterns}).Covers(n.Host, host) {
				if n.Upstreams == nil {
					n.Upstreams = map[string]string{}
				}
				n.Upstreams[host] = u
			}
		}
		g.Hosts[i] = n
		hosts = append(hosts, n.HostPatterns()...)
	}
	g.HTTPS = len(g.Hosts) > 0
	for i, f := range g.Folders {
		f = filepath.Clean(strings.TrimSpace(f))
		if !filepath.IsAbs(f) || strings.ContainsAny(f, "\"\n") {
			return fail(fmt.Errorf("%q isn't a full folder path", f))
		}
		g.Folders[i] = f
	}
	before, _ := statusOf(req.Vault)
	old := map[string]vault.GitHost{}
	for _, h := range gitHostsOf(before) {
		old[h.Host] = h
	}
	reason := gitReason(req.Vault, g)
	if g.HTTPS {
		reason += " over HTTPS; the vault adds its token for " + strings.Join(hosts, ", ")
	}
	if err := vault.SetGit(req.Vault, g, reason); err != nil {
		return fail(err)
	}
	// Audit each host entry added, changed or removed, then the setup.
	for _, h := range g.Hosts {
		o, had := old[h.Host]
		ev := ""
		switch {
		case !had:
			ev = "git host added"
		case o.Push != h.Push || o.Token != h.Token || strings.Join(o.HostPatterns(), ",") != strings.Join(h.HostPatterns(), ",") || strings.Join(o.Orgs, ",") != strings.Join(h.Orgs, ","):
			ev = "git host changed"
		}
		delete(old, h.Host)
		if ev != "" {
			record(e.log, "vault.git", req.Vault, nil, map[string]string{"event": ev, "entry": presetName(h), "hosts": strings.Join(h.HostPatterns(), ","),
				"token": map[string]string{"gh": "GitHub CLI's sign-in in this vault", "az": "Azure CLI's sign-in in this vault", "vault": "token set in the Shell"}[h.Token], "push": fmt.Sprint(h.Push)})
		}
	}
	for _, o := range old {
		record(e.log, "vault.git", req.Vault, nil, map[string]string{"event": "git host removed", "entry": presetName(o), "hosts": strings.Join(o.HostPatterns(), ",")})
	}
	d := map[string]string{"event": "setup changed", "ssh": fmt.Sprint(g.SSH), "https": fmt.Sprint(g.HTTPS), "hosts": strings.Join(hosts, ","),
		"global": fmt.Sprint(g.Global), "folders": strings.Join(g.Folders, ",")}
	var push []string
	for _, h := range g.Hosts {
		if h.Push {
			push = append(push, h.Host)
		}
	}
	d["push"] = strings.Join(push, ",")
	s, _ := statusOf(req.Vault)
	e.mu.Lock()
	v, running := e.vms[req.Vault]
	e.reapplyAllow(req.Vault)
	e.syncKube()
	e.mu.Unlock()
	if running {
		if err := pushGitHosts(v, s); err != nil {
			return fail(err)
		}
	}
	record(e.log, "vault.git", req.Vault, nil, d)
	e.noteGitIdentity(req.Vault)
	st := e.gitStateOf(s)
	res.OK, res.Git = true, &st
	return res
}

// testGitUpstreams points git hosts at local test servers. Never set in the app.
var testGitUpstreams map[string]string

// gitReason says in the Touch ID prompt what the git change does, and for which vault.
func gitReason(name string, g vault.Git) string {
	var hosts []string
	for _, h := range g.Hosts {
		hosts = append(hosts, h.Host)
	}
	r := fmt.Sprintf("change git settings of %s", vault.Label(name))
	if len(hosts) > 0 {
		h := strings.Join(hosts, ", ")
		if len(h) > 100 {
			h = fmt.Sprintf("%d hosts", len(hosts))
		}
		r += ": git on this Mac may use it for " + h
	}
	return r
}

// routedHosts is what git URLs get rewritten for: the entry's patterns, plus
// <org>.visualstudio.com for each Azure DevOps organization named.
func routedHosts(h vault.GitHost) []string {
	out := append([]string(nil), h.HostPatterns()...)
	if h.Preset == "azure-devops" {
		for _, o := range h.Orgs {
			out = append(out, strings.ToLower(o)+".visualstudio.com")
		}
	}
	return out
}

var gitOrgRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,49}$`)

// gitTokenCheck asks the vault whether a host's token source works (gh or
// az signed in, or a Shell token saved), without the token leaving it.
func (e *engine) gitTokenCheck(req request) response {
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		return response{ID: req.ID, Error: errLocked.Error(), Kind: "locked"}
	}
	out, err := v.Admin("git-token-check\n" + req.Host)
	if err == nil && !strings.HasPrefix(out, "ok") {
		err = errors.New(strings.TrimSpace(strings.TrimPrefix(out, "error ")))
	}
	if err != nil {
		return response{ID: req.ID, OK: true, Checks: []checkItem{{Name: req.Host, OK: false, Detail: err.Error()}}}
	}
	return response{ID: req.ID, OK: true, Checks: []checkItem{{Name: req.Host, OK: true}}}
}
