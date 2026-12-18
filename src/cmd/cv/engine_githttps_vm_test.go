//go:build darwin && integration

package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/pem"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

// gitHost is a GitHub stand-in (lab e13's server): git http-backend behind
// TLS, accepting only a Basic password whose SHA-256 it was given. It never
// learns the token before the vault sends it.
type gitHost struct {
	*httptest.Server
	mu      sync.Mutex
	wantSum string
	seen    map[string]int // tokens that worked -> requests
	denied  int
}

func newGitHost(t *testing.T, root string) *gitHost {
	out, err := exec.Command("git", "--exec-path").Output()
	if err != nil {
		t.Skip("no git on this Mac")
	}
	g := &gitHost{seen: map[string]int{}}
	backend := &cgi.Handler{Path: strings.TrimSpace(string(out)) + "/git-http-backend",
		Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "REMOTE_USER=vault"}}
	g.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, pw, ok := r.BasicAuth()
		h := sha256.Sum256([]byte(pw))
		g.mu.Lock()
		good := ok && g.wantSum != "" && subtle.ConstantTimeCompare([]byte(hex.EncodeToString(h[:])), []byte(g.wantSum)) == 1
		if good {
			g.seen[pw]++
		} else {
			g.denied++
		}
		g.mu.Unlock()
		if !good {
			w.Header().Set("WWW-Authenticate", `Basic realm="lab"`)
			http.Error(w, "auth required", 401)
			return
		}
		r.Header.Del("Authorization")
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(g.Close)
	return g
}

// git clone/push over HTTPS on the Mac through the vault: the token is
// made inside the vault and never shows up on the Mac. Mac-side git runs
// with its own HOME and global config only (never the user's).
func TestGitHTTPSInRealVault(t *testing.T) {
	s, _ := realEngine(t, "cvh")
	work := t.TempDir()
	repos := filepath.Join(work, "repos")
	bare := filepath.Join(repos, "owner", "demo.git")
	home := filepath.Join(work, "home")
	os.MkdirAll(home, 0o700)
	helperLog := filepath.Join(work, "helper.log")
	os.WriteFile(filepath.Join(home, "helper.sh"), []byte("#!/bin/sh\necho \"helper $1\" >> "+helperLog+"\n"), 0o755)
	gitEnv := []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"),
		"GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=/usr/bin/false", "SSH_ASKPASS=/usr/bin/false",
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@lab", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@lab"}
	gitc := func(dir string, env []string, args ...string) (string, error) {
		c := exec.Command("git", args...)
		c.Dir, c.Env = dir, env
		out, err := c.CombinedOutput()
		return string(out), err
	}
	os.MkdirAll(filepath.Dir(bare), 0o755)
	seed := filepath.Join(work, "seed")
	for _, a := range [][]string{{"init", "-q", "--bare", "-b", "main", bare}, {"-C", bare, "config", "http.receivepack", "true"},
		{"init", "-q", "-b", "main", seed}, {"-C", seed, "commit", "-q", "--allow-empty", "-m", "seed"}, {"-C", seed, "push", "-q", bare, "main"}} {
		if out, err := gitc(work, gitEnv, a...); err != nil {
			t.Fatalf("git %v: %v %s", a, err, out)
		}
	}
	host := newGitHost(t, repos)
	testGitUpstreams = map[string]string{"github.com": host.URL} // "github.com" is the local stand-in here
	defer func() { testGitUpstreams = nil }()

	s.do(request{Op: "create", Vault: "g"})
	s.do(request{Op: "unlock", Vault: "g"})
	addPlugins(t, s, "g", "git")
	// Test-only setup inside the vault: the stand-in's CA, and a token made
	// there. Only its SHA-256 comes out, for the stand-in to check.
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: host.Certificate().Raw})
	r := s.do(request{Op: "run", Vault: "g", Argv: []string{"sh", "-c", `set -e; umask 077; mkdir -p /root/.cv/git/tokens
printf '%s' "$1" > /root/.cv/git/ca.pem
head -c 24 /dev/urandom | od -An -tx1 | tr -d ' \n' | sed 's/^/ghp_vault_/' > /root/.cv/git/tokens/github.com
sha256sum < /root/.cv/git/tokens/github.com | cut -d' ' -f1`, "x", string(ca)}})
	if !r.OK || len(s.lines) != 1 || len(s.lines[0]) != 64 {
		t.Fatalf("token setup: %+v %q", r, s.lines)
	}
	host.mu.Lock()
	host.wantSum = s.lines[0]
	host.mu.Unlock()

	g := vault.Git{SSH: true, HTTPS: true, Global: true, Hosts: []vault.GitHost{{Host: "github.com", Token: "vault", Push: true}}}
	r = s.do(request{Op: "git-set", Vault: "g", Git: &g})
	if !r.OK {
		t.Fatalf("git-set: %+v", r)
	}
	st := r.Git
	t.Logf("include lines the app shows: %v", st.Include)
	// What the user would paste once, run here against the test's own global config.
	for _, line := range []string{st.Include["global"], st.Include["alias"], "git config --global credential.helper " + filepath.Join(home, "helper.sh")} {
		c := exec.Command("sh", "-c", line)
		c.Env = gitEnv
		if out, err := c.CombinedOutput(); err != nil {
			t.Fatalf("%s: %v %s", line, err, out)
		}
	}
	trace := filepath.Join(work, "trace.log")
	traceEnv := append(append([]string{}, gitEnv...), "GIT_TRACE="+trace, "GIT_TRACE_CURL="+trace, "GIT_TRACE_REDACT=0", "GIT_CURL_VERBOSE=1")

	// Global mode: a plain https://github.com/ URL goes through the vault.
	t0 := time.Now()
	clone := filepath.Join(work, "clone")
	if out, err := gitc(work, traceEnv, "clone", "-q", "https://github.com/owner/demo.git", clone); err != nil {
		t.Fatalf("clone through the vault: %v %s", err, out)
	}
	t.Logf("clone through the vault: %v", time.Since(t0).Round(time.Millisecond))
	os.WriteFile(filepath.Join(clone, "f.txt"), []byte("pushed through the vault\n"), 0o644)
	gitc(clone, gitEnv, "add", "f.txt")
	gitc(clone, gitEnv, "commit", "-q", "-m", "via vault")
	if out, err := gitc(clone, traceEnv, "push", "-q", "origin", "main"); err != nil {
		t.Fatalf("push through the vault: %v %s", err, out)
	}
	if out, _ := gitc(work, gitEnv, "-C", bare, "log", "--oneline", "-1"); !strings.Contains(out, "via vault") {
		t.Fatalf("push didn't land: %s", out)
	}
	if out, _ := gitc(clone, gitEnv, "config", "remote.origin.url"); strings.TrimSpace(out) != "https://github.com/owner/demo.git" {
		t.Fatalf("remote URL: %s", out)
	}
	// Alias mode.
	if out, err := gitc(work, traceEnv, "ls-remote", "vault-github:owner/demo.git"); err != nil || !strings.Contains(out, "refs/heads/main") {
		t.Fatalf("alias ls-remote: %v %s", err, out)
	}

	// The token never appears on the Mac side: not in git's traces
	// (redaction off), not in any file under ~/.cv or the work dir.
	host.mu.Lock()
	var token string
	for tok, n := range host.seen {
		token = tok
		t.Logf("the stand-in got the vault's token on %d requests (%d without it)", n, host.denied)
	}
	host.mu.Unlock()
	if !strings.HasPrefix(token, "ghp_vault_") {
		t.Fatalf("the stand-in never got the vault's token: %q", token)
	}
	tr, _ := os.ReadFile(trace)
	if len(tr) < 1000 || strings.Contains(string(tr), token) || strings.Contains(string(tr), "Authorization: Basic") {
		t.Fatalf("trace (%d bytes) has the token or an Authorization header", len(tr))
	}
	t.Logf("git trace: %d bytes, %d lines, no token, no Authorization header", len(tr), strings.Count(string(tr), "\n"))
	for _, dir := range []string{vault.Home(), work} {
		filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err != nil || !info.Mode().IsRegular() || strings.HasSuffix(p, ".img") || info.Size() > 64<<20 {
				return nil
			}
			if b, _ := os.ReadFile(p); strings.Contains(string(b), token) {
				t.Fatalf("token found in %s", p)
			}
			return nil
		})
	}
	if b, _ := os.ReadFile(helperLog); len(b) > 0 {
		t.Fatalf("a credential helper was asked: %s", b)
	}

	// Push switch off: fetch works, push is refused with the vault's message.
	g.Hosts[0].Push = false
	if r := s.do(request{Op: "git-set", Vault: "g", Git: &g}); !r.OK {
		t.Fatal(r.Error)
	}
	gitc(clone, gitEnv, "commit", "-q", "--allow-empty", "-m", "blocked")
	if out, err := gitc(clone, gitEnv, "fetch", "-q"); err != nil {
		t.Fatalf("fetch with push off: %v %s", err, out)
	}
	out, err := gitc(clone, gitEnv, "push", "-q", "origin", "main")
	t.Logf("push with push off: %s", strings.TrimSpace(out))
	if err == nil || !strings.Contains(out, "pushing to github.com is turned off") {
		t.Fatalf("push with push off: %v %s", err, out)
	}

	// Locked: the active file is emptied, and the alias fails fast with 503.
	s.do(request{Op: "lock", Vault: "g"})
	if b, _ := os.ReadFile(activeGitPath()); strings.Contains(string(b), "insteadOf") {
		t.Fatalf("active.gitconfig still routes after lock:\n%s", b)
	}
	t0 = time.Now()
	out, err = gitc(work, gitEnv, "ls-remote", "vault-github:owner/demo.git")
	t.Logf("locked, alias: %s (%v)", strings.TrimSpace(out), time.Since(t0).Round(time.Millisecond))
	if err == nil || !strings.Contains(out, "is locked") {
		t.Fatalf("locked: %v %s", err, out)
	}
	if b, _ := os.ReadFile(helperLog); len(b) > 0 {
		t.Fatalf("a credential helper was asked: %s", b)
	}
	var events []string
	for _, e := range s.do(request{Op: "audit"}).Audit {
		if e.Event == "vault.git" && strings.Contains(e.Detail["event"], "git-http") {
			events = append(events, e.Detail["event"])
		}
	}
	if j := strings.Join(events, "\n"); !strings.Contains(j, "git-receive-pack") || !strings.Contains(j, "DENY") {
		t.Fatalf("git-http audit: %v", events)
	}
	t.Logf("git-http audit lines: %d, e.g. %q", len(events), events[0])
}
