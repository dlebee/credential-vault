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

var gitHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,252})(:[0-9]{1,5})?$`)

// aliasFor is the remote prefix that always goes through the vault.
func aliasFor(host string) string {
	if host == "github.com" {
		return "vault-github:"
	}
	return "vault-" + strings.NewReplacer(".", "-", ":", "-").Replace(host) + ":"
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

// gitHostsOf is the vault's HTTPS hosts, if git over HTTPS is on.
func gitHostsOf(s vault.Status) []vault.GitHost {
	if !has(s.Providers, "git") {
		return nil
	}
	g := s.GitOf()
	if !g.HTTPS {
		return nil
	}
	return g.Hosts
}

// gitRules are the hosts git over HTTPS needs the vault to reach.
func gitRules(s vault.Status) []runner.Rule {
	var out []runner.Rule
	for _, h := range gitHostsOf(s) {
		target := h.Host
		if h.URL != "" {
			if u, err := url.Parse(h.URL); err == nil {
				target = u.Host
			}
		}
		if !strings.Contains(target, ":") {
			target += ":443"
		}
		out = append(out, runner.Rule{Host: target, Reason: "git over HTTPS to " + h.Host + " (the vault adds the token)", From: "Git"})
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
		from := "https://" + h.Host + "/"
		if alias {
			from = aliasFor(h.Host)
		}
		fmt.Fprintf(&b, "[url \"http://127.0.0.1:%d/%s/\"]\n\tinsteadOf = %s\n", gs.port, h.Host, from)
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
			if other, dup := claimed[h.Host]; dup {
				fmt.Fprintf(&b, "# %s is also claimed by vault %q; left out here.\n", h.Host, other)
				continue
			}
			claimed[h.Host] = s.Name
			fmt.Fprintf(&b, "[url \"http://127.0.0.1:%d/%s/\"]\n\tinsteadOf = https://%s/\n", gs.port, h.Host, h.Host)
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
		m[h.Host] = gitproxy.Host{URL: h.URL, Push: h.Push, Token: h.Token}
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
}

func (e *engine) gitStateOf(s vault.Status) gitState {
	st := gitState{Git: s.GitOf()}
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
	for _, h := range st.Hosts {
		if h.Host == "github.com" {
			st.Alias = aliasFor(h.Host)
		}
	}
	if st.Alias == "" && len(st.Hosts) > 0 {
		st.Alias = aliasFor(st.Hosts[0].Host)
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

// gitSet changes the Git plugin's setup (SSH, HTTPS hosts, scope).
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
		h.Host = strings.ToLower(strings.TrimSpace(h.Host))
		if !gitHostRE.MatchString(h.Host) || seen[h.Host] {
			return fail(fmt.Errorf("%q isn't a host name", h.Host))
		}
		if h.Token != "gh" && h.Token != "vault" {
			return fail(fmt.Errorf("%s: pick where its token comes from", h.Host))
		}
		if h.URL != "" && testGitUpstreams == nil {
			return fail(errors.New("custom git URLs are for tests only"))
		}
		if u, ok := testGitUpstreams[h.Host]; ok {
			h.URL = u
		}
		seen[h.Host] = true
		g.Hosts[i] = h
		hosts = append(hosts, h.Host)
	}
	if g.HTTPS && len(g.Hosts) == 0 {
		return fail(errors.New("add a git host for HTTPS, such as github.com"))
	}
	for i, f := range g.Folders {
		f = filepath.Clean(strings.TrimSpace(f))
		if !filepath.IsAbs(f) || strings.ContainsAny(f, "\"\n") {
			return fail(fmt.Errorf("%q isn't a full folder path", f))
		}
		g.Folders[i] = f
	}
	reason := fmt.Sprintf("let git on this Mac use vault %s", req.Vault)
	if g.HTTPS {
		reason += " over HTTPS for " + strings.Join(hosts, ", ")
	}
	if err := vault.SetGit(req.Vault, g, reason); err != nil {
		return fail(err)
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
	st := e.gitStateOf(s)
	res.OK, res.Git = true, &st
	return res
}

// testGitUpstreams points git hosts at local test servers. Never set in the app.
var testGitUpstreams map[string]string
