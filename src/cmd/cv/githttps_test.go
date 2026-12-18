package main

import (
	"bufio"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/vault"
)

func TestGitHTTPSSetupAndScopes(t *testing.T) {
	s := ready(t, "git")
	if r := s.do(request{Op: "git-https", Vault: "dev"}); !r.OK || !r.Git.SSH || r.Git.HTTPS {
		t.Fatalf("default git setup should be SSH only: %+v", r.Git)
	}
	bad := []vault.Git{
		{HTTPS: true, Hosts: []vault.GitHost{{Host: "github.com"}}},
		{HTTPS: true, Hosts: []vault.GitHost{{Host: "https://github.com", Token: "gh"}}},
		{HTTPS: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh", URL: "https://evil.example"}}},
		{HTTPS: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh"}}, Folders: []string{"relative/dir"}},
	}
	for _, g := range bad {
		if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); r.OK {
			t.Fatalf("accepted %+v", g)
		}
	}
	work := t.TempDir()
	g := vault.Git{SSH: false, HTTPS: true, Global: true, Folders: []string{work},
		Hosts: []vault.GitHost{{Host: "github.com", Token: "gh", Push: true}}}
	r := s.do(request{Op: "git-set", Vault: "dev", Git: &g})
	if !r.OK || r.Git.Port == 0 || r.Git.Alias != "vault-github:" || !r.Git.Active {
		t.Fatalf("git-set: %+v", r)
	}
	// The app shows one line per scope; it never edits ~/.gitconfig.
	if r.Git.Include["global"] != "git config --global --add include.path '"+activeGitPath()+"'" ||
		r.Git.Include["alias"] != "git config --global --add include.path '"+aliasGitPath("dev")+"'" ||
		r.Git.Include["folder:"+work] != "git config --global --add 'includeIf.gitdir:"+work+"/.path' '"+vaultGitPath("dev")+"'" {
		t.Fatalf("include lines: %v", r.Git.Include)
	}
	// github.com joins the vault's rules; the SSH agent socket goes away.
	v := s.do(request{Op: "status"}).Vaults[0]
	if len(v.Rules) != 1 || v.Rules[0].Host != "github.com:443" || v.Rules[0].From != "Git" {
		t.Fatalf("rules: %+v", v.Rules)
	}
	if _, err := os.Stat(agentSocket("dev")); err == nil {
		t.Fatal("SSH agent socket open with SSH off")
	}
	port := fmt.Sprint(r.Git.Port)
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	tok, _ := gitLocalToken("dev")
	active := read(activeGitPath())
	if !strings.Contains(active, `[url "http://127.0.0.1:`+port+`/github.com/"]`+"\n\tinsteadOf = https://github.com/") ||
		!strings.Contains(active, "extraHeader = X-CV-Token: "+tok) || strings.Contains(active, "vault-github") {
		t.Fatalf("active.gitconfig while unlocked:\n%s", active)
	}
	alias := read(aliasGitPath("dev"))
	if !strings.Contains(alias, "insteadOf = vault-github:") || strings.Contains(alias, "insteadOf = https://") {
		t.Fatalf("alias file:\n%s", alias)
	}
	if f := read(vaultGitPath("dev")); !strings.Contains(f, "insteadOf = https://github.com/") {
		t.Fatalf("folder file:\n%s", f)
	}

	// The local listener: wrong token is refused with 403 (never 401).
	resp, err := http.Get("http://127.0.0.1:" + port + "/github.com/o/r.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 403 || !strings.Contains(string(body), "access token") {
		t.Fatalf("no token: %d %s", resp.StatusCode, body)
	}

	// Lock: the active file is emptied, and the listener answers 503.
	s.do(request{Op: "lock", Vault: "dev"})
	if a := read(activeGitPath()); strings.Contains(a, "insteadOf") {
		t.Fatalf("active.gitconfig after lock:\n%s", a)
	}
	req, _ := http.NewRequest("GET", "http://127.0.0.1:"+port+"/github.com/o/r.git/info/refs?service=git-upload-pack", nil)
	req.Header.Set("X-CV-Token", tok)
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 503 || !strings.Contains(string(body), "is locked") {
		t.Fatalf("locked: %d %s", resp.StatusCode, body)
	}
	// Unlock fills it again.
	s.do(request{Op: "unlock", Vault: "dev"})
	if a := read(activeGitPath()); !strings.Contains(a, "insteadOf = https://github.com/") {
		t.Fatalf("active.gitconfig after unlock:\n%s", a)
	}
	var events []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.git" {
			events = append(events, e.Detail["event"])
		}
	}
	if j := strings.Join(events, "|"); !strings.Contains(j, "setup changed") || !strings.Contains(j, "active.gitconfig routes github.com") || !strings.Contains(j, "active.gitconfig emptied") {
		t.Fatalf("git audit: %v", events)
	}
}

func TestGitSetAsksTouchIDWhenItWidens(t *testing.T) {
	s, fs := start(t)
	r := s.do(request{Op: "init-begin"})
	s.do(request{Op: "init-confirm", Answers: []string{r.Words[r.Check[0]-1], r.Words[r.Check[1]-1]}})
	s.do(request{Op: "create", Vault: "dev", Providers: []string{"git"}})
	fs.Deny = true
	g := vault.Git{SSH: true, HTTPS: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh"}}}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); r.Kind != "denied" {
		t.Fatalf("adding a host without Touch ID: %+v", r)
	}
	fs.Deny = false
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); !r.OK {
		t.Fatal(r.Error)
	}
	// Turning pushing off narrows: no Touch ID needed.
	fs.Deny = true
	g.SSH = false
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); !r.OK {
		t.Fatalf("narrowing asked for Touch ID: %+v", r)
	}
	g.Hosts[0].Push = true
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); r.Kind != "denied" {
		t.Fatalf("turning pushing on without Touch ID: %+v", r)
	}
}

// A crash leaves active.gitconfig full; the next engine start empties it.
func TestEngineStartEmptiesActiveGitConfig(t *testing.T) {
	s := ready(t, "git")
	g := vault.Git{HTTPS: true, Global: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "gh"}}}
	s.do(request{Op: "git-set", Vault: "dev", Git: &g})
	if b, _ := os.ReadFile(activeGitPath()); !strings.Contains(string(b), "insteadOf") {
		t.Fatal("not filled")
	}
	// A second engine on the same home, as after a crash: no vault runs.
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	go runEngine(inR, outW, audit.Log{Path: filepath.Join(vault.Home(), "audit.log")}, (&fakeRunner{}).start)
	s2 := &session{t: t, in: inW, out: bufio.NewScanner(outR)}
	s2.do(request{Op: "status"})
	if b, _ := os.ReadFile(activeGitPath()); strings.Contains(string(b), "insteadOf") {
		t.Fatalf("still routing after restart:\n%s", b)
	}
}

func TestValidHostPattern(t *testing.T) {
	good := map[string]string{
		"git.example.com": "git.example.com", "*.example.com": "*.example.com", "**.example.com": "**.example.com",
		" Git.Example.COM ": "git.example.com", "https://git.example.com/": "git.example.com", "git.example.com:8443": "git.example.com:8443",
		"*.corp.example.co.uk": "*.corp.example.co.uk",
	}
	for in, want := range good {
		if got, err := validHostPattern(in); err != nil || got != want {
			t.Errorf("%q: %q %v, want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"", "*", "**", "*.com", "**.com", "*.", "a.*.example.com", "git*.example.com", "*.*.example.com",
		"localhost", "exa mple.com", "-bad.example.com", "*.example.com:443", "git.example.com:http", "***.example.com"} {
		if got, err := validHostPattern(in); err == nil {
			t.Errorf("%q accepted as %q", in, got)
		}
	}
}

func TestGitHostPresets(t *testing.T) {
	cases := []struct {
		in       vault.GitHost
		patterns string
		alias    string
		key      string
		err      string
	}{
		{vault.GitHost{Preset: "github", Token: "gh"}, "github.com", "vault-github:", "github", ""},
		{vault.GitHost{Preset: "github", Token: "vault"}, "github.com", "vault-github:", "github", ""},
		{vault.GitHost{Preset: "gitlab", Token: "vault"}, "gitlab.com", "vault-gitlab:", "gitlab", ""},
		{vault.GitHost{Preset: "bitbucket", Token: "vault"}, "bitbucket.org", "vault-bitbucket:", "bitbucket", ""},
		{vault.GitHost{Preset: "azure-devops", Token: "vault"}, "dev.azure.com,*.visualstudio.com", "vault-azure:", "azure-devops", ""},
		{vault.GitHost{Preset: "custom", Host: "*.corp.test", Token: "vault"}, "*.corp.test", "vault-corp-test:", "_.corp.test", ""},
		{vault.GitHost{Preset: "custom", Host: "git.corp.test", Token: "vault"}, "git.corp.test", "vault-git-corp-test:", "git.corp.test", ""},
		{vault.GitHost{Host: "github.com", Token: "gh"}, "github.com", "vault-github:", "github", ""}, // from before presets
		{vault.GitHost{Host: "gitlab.example.com", Token: "vault"}, "gitlab.example.com", "vault-gitlab-example-com:", "gitlab.example.com", ""},
		{vault.GitHost{Preset: "gitlab", Token: "gh"}, "", "", "", "only for GitHub"},
		{vault.GitHost{Preset: "custom", Host: "*.corp.test", Token: "gh"}, "", "", "", "only for the GitHub preset"},
		{vault.GitHost{Preset: "custom", Host: "*", Token: "vault"}, "", "", "", "every host"},
		{vault.GitHost{Preset: "custom", Host: "*.com", Token: "vault"}, "", "", "", "top-level domain"},
		{vault.GitHost{Preset: "nope", Token: "vault"}, "", "", "", "unknown"},
		{vault.GitHost{Preset: "github"}, "", "", "", "pick where its token"},
	}
	for _, c := range cases {
		h, err := normalizeGitHost(c.in)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%+v: %v, want %q", c.in, err, c.err)
			}
			continue
		}
		if err != nil || strings.Join(h.HostPatterns(), ",") != c.patterns || aliasesOf(h)[0].Alias != c.alias || tokenKey(h) != c.key {
			t.Errorf("%+v: %+v %v aliases=%v key=%s", c.in, h, err, aliasesOf(h), tokenKey(h))
		}
	}
}

// The sheet shows the hosts before Touch ID; the vault's rules, the include
// files and the vault's own host list follow the entries; adds and removes
// are audited.
func TestGitHostEntries(t *testing.T) {
	s := ready(t, "git")
	var sent []string
	s.runner.admin = func(op string) (string, error) {
		if strings.HasPrefix(op, "git-https\n") {
			sent = append(sent, strings.TrimPrefix(op, "git-https\n"))
		}
		return "ok\n", nil
	}
	r := s.do(request{Op: "git-host-check", Git: &vault.Git{Hosts: []vault.GitHost{{Preset: "azure-devops", Token: "vault", Push: true}}}})
	if !r.OK || strings.Join(r.Git.Entries[0].Patterns, ",") != "dev.azure.com,*.visualstudio.com" || r.Git.Entries[0].TokenCommand != "cv-git-token azure-devops" || len(r.Git.Presets) != 4 {
		t.Fatalf("check: %+v", r)
	}
	if r := s.do(request{Op: "git-host-check", Git: &vault.Git{Hosts: []vault.GitHost{{Preset: "custom", Host: "**", Token: "vault"}}}}); r.OK {
		t.Fatal("a bare ** passed the check")
	}
	g := vault.Git{SSH: true, Global: true, Hosts: []vault.GitHost{{Preset: "github", Token: "gh", Push: true},
		{Preset: "azure-devops", Token: "vault"}, {Preset: "custom", Host: "*.corp.test", Token: "vault"}}}
	r = s.do(request{Op: "git-set", Vault: "dev", Git: &g})
	if !r.OK || !r.Git.HTTPS || len(r.Git.Entries) != 3 {
		t.Fatalf("git-set: %+v", r)
	}
	var rules []string
	for _, x := range s.do(request{Op: "status"}).Vaults[0].Rules {
		rules = append(rules, x.Host)
	}
	if strings.Join(rules, " ") != "github.com:443 dev.azure.com:443 *.visualstudio.com:443 *.corp.test:443" {
		t.Fatalf("rules: %v", rules)
	}
	last := sent[len(sent)-1]
	for _, want := range []string{`"*.corp.test":{"push":false,"token":"vault","patterns":["*.corp.test"],"tokenKey":"_.corp.test"}`,
		`"dev.azure.com":{"push":false,"token":"vault","patterns":["dev.azure.com","*.visualstudio.com"],"user":"pat","tokenKey":"azure-devops"}`,
		`"github.com":{"push":true,"token":"gh","patterns":["github.com"],"tokenKey":"github"}`} {
		if !strings.Contains(last, want) {
			t.Fatalf("hosts sent to the vault: %s\nmissing %s", last, want)
		}
	}
	read := func(p string) string { b, _ := os.ReadFile(p); return string(b) }
	active, alias := read(activeGitPath()), read(aliasGitPath("dev"))
	if !strings.Contains(active, "insteadOf = https://github.com/") || !strings.Contains(active, "insteadOf = https://dev.azure.com/") || strings.Contains(active, "corp.test") {
		t.Fatalf("active.gitconfig:\n%s", active)
	}
	for _, a := range []string{"/github.com/\"]\n\tinsteadOf = vault-github:", "/dev.azure.com/\"]\n\tinsteadOf = vault-azure:", "/\"]\n\tinsteadOf = vault-visualstudio:", "/\"]\n\tinsteadOf = vault-corp-test:"} {
		if !strings.Contains(alias, a) {
			t.Fatalf("alias file missing %q:\n%s", a, alias)
		}
	}
	// Remove Azure DevOps, turn GitHub's push off.
	g.Hosts = []vault.GitHost{{Preset: "github", Token: "gh"}, {Preset: "custom", Host: "*.corp.test", Token: "vault"}}
	if r := s.do(request{Op: "git-set", Vault: "dev", Git: &g}); !r.OK {
		t.Fatal(r.Error)
	}
	var events []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.git" && strings.HasPrefix(e.Detail["event"], "git host") {
			events = append(events, e.Detail["event"]+" "+e.Detail["entry"]+" "+e.Detail["hosts"])
		}
	}
	want := "git host added GitHub github.com|git host added Azure DevOps dev.azure.com,*.visualstudio.com|git host added Custom *.corp.test|git host changed GitHub github.com|git host removed Azure DevOps dev.azure.com,*.visualstudio.com"
	if strings.Join(events, "|") != want {
		t.Fatalf("audit:\n%s\nwant\n%s", strings.Join(events, "|"), want)
	}
}
