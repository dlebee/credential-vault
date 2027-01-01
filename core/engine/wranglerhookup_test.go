//go:build !windows

package engine

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// wranglerLab has an engine with vaults whose Wrangler channel says its name.
type wranglerLab struct {
	t    *testing.T
	e    *Engine
	appr *stubApprover
	home string
}

func newWranglerLab(t *testing.T, vaults ...string) *wranglerLab {
	t.Helper()
	l := &wranglerLab{t: t, home: t.TempDir(), appr: &stubApprover{result: biometric.Approved}}
	t.Setenv("HOME", l.home)
	l.e = &Engine{root: filepath.Join(l.home, ".cv"), approver: l.appr, keys: statemac.NewEphemeral(), open: map[string]*session{}}
	t.Cleanup(l.e.wranglerClose)
	for _, v := range vaults {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, v+" "+r.Method+" "+r.URL.RequestURI()+" "+r.Header.Get("Authorization"))
		}))
		t.Cleanup(srv.Close)
		l.write("channels/"+v+"/wrangler/api/port", srv.URL[strings.LastIndex(srv.URL, ":")+1:]+"\n")
		l.e.open[v] = &session{}
	}
	return l
}

func (l *wranglerLab) write(name, body string) {
	l.t.Helper()
	path := filepath.Join(l.e.root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		l.t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		l.t.Fatal(err)
	}
}

func (l *wranglerLab) ask(vault string, params map[string]any) string {
	l.t.Helper()
	r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", params)
	if err != nil {
		l.t.Fatal(err)
	}
	raw, _ := l.e.hostMacHookup(context.Background(), vault, "wrangler", &manifest.Manifest{ID: "wrangler", Repository: manifest.OfficialRepository}, r)
	return string(raw)
}

func (l *wranglerLab) call(vault, op string) string {
	l.t.Helper()
	return l.ask(vault, map[string]any{"op": op, "follow": true})
}

// terminal is what a new Terminal window has: the address and the token.
func (l *wranglerLab) terminal(env ...string) (base, token string) {
	l.t.Helper()
	if _, err := os.Stat("/bin/zsh"); err != nil {
		l.t.Skip("no zsh")
	}
	c := exec.Command("/bin/zsh", "-i", "-c", `echo "$CLOUDFLARE_API_BASE_URL $CLOUDFLARE_API_TOKEN"`)
	c.Env = append([]string{"HOME=" + l.home, "PATH=/usr/bin:/bin"}, env...)
	out, err := c.Output()
	if err != nil {
		l.t.Fatal(err)
	}
	base, token, _ = strings.Cut(strings.TrimSuffix(string(out), "\n"), " ")
	return base, token
}

func (l *wranglerLab) get(base, token string) string {
	l.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, base+"/accounts?a=1;b", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b)
}

func wantIn(t *testing.T, got, want string) {
	t.Helper()
	if !strings.Contains(got, want) {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestWranglerHookup(t *testing.T) {
	l := newWranglerLab(t, "dev", "prod")
	rc := filepath.Join(l.home, ".zshrc")
	const before = "export MINE=1"
	if err := os.WriteFile(rc, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	got := l.call("dev", "get")
	wantIn(t, got, `"state":"off"`)
	wantIn(t, got, `"file":"~/.zshrc"`)
	l.appr.result = biometric.Cancelled
	wantIn(t, l.call("dev", "on"), "not approved")
	if base, _ := l.terminal(); base != "" {
		t.Fatal("on without approval")
	}
	l.appr.result = biometric.Approved
	l.e.open["none"] = &session{}
	wantIn(t, l.call("none", "on"), "no address for wrangler")
	wantIn(t, l.ask("dev", map[string]any{"op": "on", "token": "cv-vault-" + strings.Repeat("a", 64)}), "update the Wrangler plugin")
	wantIn(t, l.call("dev", "on"), `"state":"on"`)
	if r := l.appr.reqs[len(l.appr.reqs)-1].Reason; !strings.Contains(r, "wrangler on this Mac") || !strings.Contains(r, "vault dev") || !strings.Contains(r, "~/.zshrc") {
		t.Fatalf("reason %q", r)
	}
	base, token := l.terminal()
	if !regexp.MustCompile(`^http://127\.0\.0\.1:\d+/client/v4$`).MatchString(base) || !wranglerPlaceholder.MatchString(token) {
		t.Fatalf("a new terminal has %q %q", base, token)
	}
	wantIn(t, l.call("dev", "get"), `"placeholder":"`+token+`"`)
	if got := l.get(base, token); got != "dev GET /client/v4/accounts?a=1;b Bearer "+token {
		t.Fatalf("dev got %q", got)
	}
	if raw, _ := os.ReadFile(rc); strings.Contains(string(raw), token) {
		t.Fatal("the placeholder is in ~/.zshrc")
	}
	for _, name := range []string{"env.sh", "placeholder"} {
		if fi, err := os.Stat(filepath.Join(l.e.root, "wrangler", name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s %v %v", name, fi, err)
		}
	}
	// The person's own sign-in for one terminal wins.
	for _, own := range []string{"CLOUDFLARE_API_TOKEN=mine", "CLOUDFLARE_API_KEY=mine"} {
		if got, _ := l.terminal(own); strings.Contains(got, "127.0.0.1") {
			t.Errorf("%s: %q", own, got)
		}
	}
	// A web page with a name of its own that leads here gets nothing.
	req, _ := http.NewRequest(http.MethodGet, base+"/accounts", nil)
	req.Host = "evil.example.com"
	if resp, err := http.DefaultClient.Do(req); err != nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("another host name: %v %v", resp, err)
	}

	// Each vault has its own switch.
	got = l.call("prod", "get")
	wantIn(t, got, `"state":"off"`)
	if strings.Contains(got, token) {
		t.Fatal("a vault that is off got the placeholder")
	}
	wantIn(t, l.call("prod", "on"), `"state":"on"`)
	wantIn(t, l.call("dev", "get"), `"state":"on"`)
	if b, tok := l.terminal(); b != base || tok != token {
		t.Fatal("the second vault changed the settings")
	}
	// The order decides, for a terminal that is open already too.
	wantIn(t, l.get(base, token), "dev GET")
	setOrder(t, l.e, "prod", "dev")
	wantIn(t, l.get(base, token), "prod GET")
	prod := l.e.open["prod"]
	delete(l.e.open, "prod") // it locks
	wantIn(t, l.get(base, token), "dev GET")
	dev := l.e.open["dev"]
	delete(l.e.open, "dev")
	wantIn(t, l.get(base, token), "vault prod is locked")
	l.e.open["prod"], l.e.open["dev"] = prod, dev
	// Off in one leaves the other.
	wantIn(t, l.call("prod", "off"), `"state":"off"`)
	wantIn(t, l.call("dev", "get"), `"state":"on"`)
	wantIn(t, l.get(base, token), "dev GET")
	// Removing a vault that is off changes nothing; removing the last ends it.
	if err := l.e.wranglerHookupDrop(context.Background(), "prod"); err != nil {
		t.Fatal(err)
	}
	wantIn(t, l.get(base, token), "dev GET")
	if err := l.e.wranglerHookupDrop(context.Background(), "dev"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(rc); string(raw) != before {
		t.Fatalf("~/.zshrc is %q", raw)
	}
	if _, err := os.Stat(l.e.wranglerDir()); err == nil {
		t.Fatal("the settings are still there")
	}
	wantIn(t, l.get(base, token), "switched off")
	// On again: a new placeholder.
	wantIn(t, l.call("dev", "on"), `"state":"on"`)
	if _, tok := l.terminal(); tok == token {
		t.Fatal("the earlier placeholder is used again")
	}
	r, _ := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]any{"op": "on"})
	raw, _ := l.e.hostMacHookup(context.Background(), "dev", "wrangler", &manifest.Manifest{ID: "wrangler", Repository: "github.com/example/cloudflare"}, r)
	wantIn(t, string(raw), "has no Mac hookup")
}

// What an earlier version had switched on stays on once the vault shows the
// placeholder in the settings. A file another program wrote switches nothing
// on.
func TestWranglerCarriesOver(t *testing.T) {
	hold := "cv-vault-" + strings.Repeat("a", 64)
	legacy := func(l *wranglerLab) {
		l.write("wrangler/vault", "dev\n")
		l.write("wrangler/env.sh", "case x in\n\texport CLOUDFLARE_API_BASE_URL='http://127.0.0.1:1/client/v4'\n\texport CLOUDFLARE_API_TOKEN='"+hold+"'\nesac\n")
	}
	l := newWranglerLab(t, "dev", "prod")
	legacy(l)
	// The plugin that is installed still: on, as before.
	wantIn(t, l.ask("dev", map[string]any{"op": "get"}), `"state":"on"`)
	wantIn(t, l.ask("prod", map[string]any{"op": "get"}), `"state":"off"`)
	// Another vault goes on first: dev keeps its place and its placeholder.
	wantIn(t, l.call("prod", "on"), hold)
	wantIn(t, l.ask("dev", map[string]any{"op": "get", "follow": true, "token": hold}), `"placeholder":"`+hold+`"`)
	if l.e.wranglerLegacy() != "" || !l.e.switchOn(wranglerPlugin, "dev") || len(l.appr.reqs) != 1 {
		t.Fatalf("not carried over; asked %d times", len(l.appr.reqs))
	}
	base, token := l.terminal()
	if token != hold {
		t.Fatalf("the placeholder changed: %q", token)
	}
	wantIn(t, l.get(base, token), "dev GET")

	l = newWranglerLab(t, "dev")
	legacy(l)
	got := l.ask("dev", map[string]any{"op": "get", "follow": true, "token": "cv-vault-" + strings.Repeat("b", 64)})
	wantIn(t, got, `"state":"off"`)
	if strings.Contains(got, hold) || l.e.switchOn(wranglerPlugin, "dev") {
		t.Fatalf("a file alone switched dev on: %s", got)
	}
}
