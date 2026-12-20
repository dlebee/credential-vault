package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSupervisor answers CV_INTEGRATION_SOCKET the way the vault's
// supervisor does: "providers" lists plugins, other lines are relayed.
type fakeSupervisor struct {
	mu        sync.Mutex
	providers []provider
	hosts     map[string]gitHosts
	creds     map[string]gitCredential // plugin -> answer
	credCalls atomic.Int32
	asked     []string // hosts asked for, in order
}

func startFakeSupervisor(t *testing.T, f *fakeSupervisor) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "cvi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "i.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c)
		}
	}()
	return sock
}

func (f *fakeSupervisor) serve(c net.Conn) {
	defer c.Close()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	if err != nil {
		return
	}
	var req struct {
		Call   string          `json:"call"`
		For    string          `json:"for"`
		To     string          `json:"to"`
		Params json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(line, &req)
	reply := func(v any, msg string) {
		out := map[string]any{"id": 1}
		if msg != "" {
			out["error"] = map[string]any{"code": -32000, "message": msg}
		} else {
			out["result"] = v
		}
		raw, _ := json.Marshal(out)
		_, _ = c.Write(append(raw, '\n'))
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	switch req.Call {
	case "providers":
		if req.For != callGitHosts {
			reply(nil, "git does not accept "+req.For)
			return
		}
		reply(map[string]any{"providers": f.providers}, "")
	case callGitHosts:
		reply(f.hosts[req.To], "")
	case callGitCredential:
		var p struct {
			Host string `json:"host"`
		}
		_ = json.Unmarshal(req.Params, &p)
		f.asked = append(f.asked, p.Host)
		f.credCalls.Add(1)
		c, ok := f.creds[req.To]
		if !ok {
			reply(nil, req.To+" does not serve "+p.Host)
			return
		}
		reply(c, "")
	default:
		reply(nil, fmt.Sprintf("unknown call %q", req.Call))
	}
}

func twoProviders() *fakeSupervisor {
	return &fakeSupervisor{
		providers: []provider{{Plugin: "azure-cli", Title: "Azure CLI"}, {Plugin: "github-cli", Title: "GitHub CLI"}},
		hosts: map[string]gitHosts{
			"github-cli": {SignedIn: true, Account: "octo-lab", Hosts: []string{"github.com"}},
			"azure-cli":  {SignedIn: true, Account: "lab@example.com", Hosts: []string{"dev.azure.com", "*.visualstudio.com"}},
		},
		creds: map[string]gitCredential{
			"github-cli": {Username: "x-access-token", Token: "gh-lab-token"},
			"azure-cli":  {Username: "x-access-token", Token: "az-lab-token", Scheme: "bearer", ExpiresAt: time.Now().Add(time.Hour).UTC().Format(time.RFC3339)},
		},
	}
}

func testConfig(t *testing.T, sup *fakeSupervisor) *config {
	t.Helper()
	st, err := openStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config{store: st, Now: time.Now, Runner: ExecRunner{}}
	if sup != nil {
		cfg.integ = socketIntegrator{path: startFakeSupervisor(t, sup)}
	}
	cfg.providers = newProviders(cfg.integ, cfg.Now)
	return cfg
}

// Each host gets the credential of the plugin that signs in to it, with
// that plugin's scheme: GitHub CLI basic, Azure CLI bearer.
func TestHostTokenFromProviders(t *testing.T) {
	sup := twoProviders()
	cfg := testConfig(t, sup)
	ctx := context.Background()
	gh, _ := hostFromPattern("github.com")
	tok, bearer, user, err := hostToken(ctx, cfg, gh, "github.com")
	if err != nil || tok != "gh-lab-token" || bearer || user != "x-access-token" {
		t.Fatalf("github: %q bearer=%v user=%q err=%v", tok, bearer, user, err)
	}
	az := defaultHosts([]string{"dev.azure.com", "*.visualstudio.com"})[0]
	for _, host := range []string{"dev.azure.com", "contoso.visualstudio.com"} {
		tok, bearer, _, err = hostToken(ctx, cfg, az, host)
		if err != nil || tok != "az-lab-token" || !bearer {
			t.Fatalf("%s: %q bearer=%v err=%v", host, tok, bearer, err)
		}
	}
	if got := strings.Join(sup.asked, ","); got != "github.com,dev.azure.com,contoso.visualstudio.com" {
		t.Fatalf("asked for %s", got)
	}
}

// git opens several requests at once: the provider is asked once, and
// again only after a 401 makes the proxy forget the token.
func TestProviderTokenCachedAndForgotten(t *testing.T) {
	sup := twoProviders()
	cfg := testConfig(t, sup)
	gh, _ := hostFromPattern("github.com")
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if n := sup.credCalls.Load(); n != 1 {
		t.Fatalf("provider asked %d times, want 1", n)
	}
	cfg.providers.forget("github.com")
	if _, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err != nil {
		t.Fatal(err)
	}
	if n := sup.credCalls.Load(); n != 2 {
		t.Fatalf("after forget asked %d times, want 2", n)
	}
}

// A token that expires soon is not reused past its expiry.
func TestProviderTokenExpiry(t *testing.T) {
	sup := twoProviders()
	sup.creds["github-cli"] = gitCredential{Token: "short", ExpiresAt: time.Now().Add(90 * time.Second).UTC().Format(time.RFC3339)}
	cfg := testConfig(t, sup)
	gh, _ := hostFromPattern("github.com")
	for i := 0; i < 2; i++ {
		if _, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err != nil {
			t.Fatal(err)
		}
	}
	if n := sup.credCalls.Load(); n != 2 {
		t.Fatalf("an almost expired token was reused: %d asks", n)
	}
}

// No plugin signs in to the host: a pasted token is used, else a clear
// error. A signed-out provider serves nothing. Paste ignores providers.
func TestHostTokenFallbacks(t *testing.T) {
	sup := twoProviders()
	sup.hosts["github-cli"] = gitHosts{SignedIn: false, Hosts: []string{"github.com"}}
	cfg := testConfig(t, sup)
	ctx := context.Background()
	gh, _ := hostFromPattern("github.com")
	_, _, _, err := hostToken(ctx, cfg, gh, "github.com")
	if err == nil || !strings.Contains(err.Error(), "GitHub CLI is not signed in in this vault") {
		t.Fatalf("err %v", err)
	}
	other, _ := hostFromPattern("git.example.com")
	if _, _, _, err := hostToken(ctx, cfg, other, "git.example.com"); err == nil || !strings.Contains(err.Error(), "no plugin in this vault is signed in to git.example.com") {
		t.Fatalf("unserved host: %v", err)
	}
	gl, _ := hostFromPattern("gitlab.com")
	cfg.store.setPending("gitlab")
	if err := cfg.store.pasteToken("gitlab", "glpat-lab"); err != nil {
		t.Fatal(err)
	}
	if tok, _, _, err := hostToken(ctx, cfg, gl, "gitlab.com"); err != nil || tok != "glpat-lab" {
		t.Fatalf("pasted fallback: %q %v", tok, err)
	}
	az := defaultHosts([]string{"dev.azure.com"})[0]
	az.Token = tokenPaste
	if _, _, _, err := hostToken(ctx, cfg, az, "dev.azure.com"); err == nil || !strings.Contains(err.Error(), "no pasted token") {
		t.Fatalf("paste source used a provider: %v", err)
	}
	if sup.credCalls.Load() != 0 {
		t.Fatal("a provider was asked for a host it does not serve")
	}
}

// Without an integration socket (an older vault), only pasted tokens work.
func TestHostTokenNoIntegration(t *testing.T) {
	cfg := testConfig(t, nil)
	gh, _ := hostFromPattern("github.com")
	if _, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err == nil {
		t.Fatal("token without providers or paste")
	}
}

// The Hosts tab learns which plugin serves each host, never a token.
func TestListHostsNamesProvider(t *testing.T) {
	sup := twoProviders()
	cfg := testConfig(t, sup)
	if err := cfg.store.setHosts(defaultHosts([]string{"github.com", "gitlab.com", "dev.azure.com"})); err != nil {
		t.Fatal(err)
	}
	res, rerr := dispatch(rpcRequest{Method: "listHosts"}, cfg)
	if rerr != nil {
		t.Fatal(rerr.Message)
	}
	raw, _ := json.Marshal(res)
	for _, want := range []string{`"via":"GitHub CLI","account":"octo-lab"`, `"via":"Azure CLI","account":"lab@example.com"`} {
		if !strings.Contains(string(raw), want) {
			t.Fatalf("listHosts lacks %s: %s", want, raw)
		}
	}
	if strings.Contains(string(raw), "lab-token") {
		t.Fatalf("token in listHosts: %s", raw)
	}
	if sup.credCalls.Load() != 0 {
		t.Fatal("listing hosts asked for a credential")
	}
}

// Stored hosts from older versions (gh, az) read as auto.
func TestOldTokenSourcesReadAsAuto(t *testing.T) {
	for in, want := range map[string]string{"gh": tokenAuto, "az": tokenAuto, "auto": tokenAuto, "paste": tokenPaste} {
		if got, ok := tokenSource(in); !ok || got != want {
			t.Fatalf("%s -> %s", in, got)
		}
	}
	if _, ok := tokenSource("curl"); ok {
		t.Fatal("unknown source accepted")
	}
}

// With no hosts stored, Git serves the hosts its providers bring: one row
// per preset, push denied, routed by the proxy. Saving a row keeps it;
// a provider's row cannot be removed from Git.
func TestProviderHostsWithNothingStored(t *testing.T) {
	sup := twoProviders()
	cfg := testConfig(t, sup)
	hosts := effectiveHosts(context.Background(), cfg)
	var ids []string
	for _, h := range hosts {
		ids = append(ids, h.ID+"="+strings.Join(h.Patterns, "+")+"/"+h.Push)
	}
	if got := strings.Join(ids, " "); got != "azure-devops=dev.azure.com+*.visualstudio.com/denied github=github.com/denied" {
		t.Fatalf("hosts %s", got)
	}
	if d := decide("GET", "/github.com/acme/widgets.git/info/refs", "git-upload-pack", hosts); d.Code != 0 {
		t.Fatalf("github.com refused: %+v", d)
	}
	if d := decide("GET", "/gitlab.com/acme/widgets.git/info/refs", "git-upload-pack", hosts); d.Code == 0 {
		t.Fatal("a host no one serves was routed")
	}
	if _, rerr := dispatch(rpcRequest{Method: "removeHost", Params: []byte(`{"id":"github"}`)}, cfg); rerr == nil || !strings.Contains(rerr.Message, "comes from a plugin") {
		t.Fatalf("remove provider row: %+v", rerr)
	}
	if _, rerr := dispatch(rpcRequest{Method: "saveHost", Params: []byte(`{"id":"github","push":"allowed"}`)}, cfg); rerr != nil {
		t.Fatal(rerr.Message)
	}
	stored, _ := cfg.store.snapshot()
	if len(stored) != 1 || stored[0].ID != "github" || stored[0].Push != pushAllow {
		t.Fatalf("stored %+v", stored)
	}
	if n := len(effectiveHosts(context.Background(), cfg)); n != 2 {
		t.Fatalf("github listed twice: %d rows", n)
	}
}

// Adding or removing a provider plugin makes the proxy tell Git's tab,
// so git's config gets the new hosts without opening the tab.
func TestWatchProvidersNotifies(t *testing.T) {
	sup := twoProviders()
	sup.providers = sup.providers[:1] // Azure CLI only
	sock := startFakeSupervisor(t, sup)
	dir, err := os.MkdirTemp("", "cvw")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	cfg := config{
		Vault: "prod", ControlSocket: filepath.Join(dir, "c.sock"), GitSocket: filepath.Join(dir, "g.sock"),
		DataDir: filepath.Join(dir, "d"), Integration: sock, Runner: ExecRunner{}, WatchEvery: 20 * time.Millisecond,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	conn, err := net.Dial("unix", cfg.ControlSocket)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	lines := make(chan string, 16)
	go func() {
		r := bufio.NewReader(conn)
		for {
			l, err := r.ReadString('\n')
			if err != nil {
				return
			}
			lines <- l
		}
	}()
	expectNone := time.After(150 * time.Millisecond)
	select {
	case l := <-lines:
		t.Fatalf("notified with no change: %s", l)
	case <-expectNone:
	}
	sup.mu.Lock()
	sup.providers = append(sup.providers, provider{Plugin: "github-cli", Title: "GitHub CLI"})
	sup.mu.Unlock()
	select {
	case l := <-lines:
		if !strings.Contains(l, `"method":"hostsChanged"`) {
			t.Fatalf("note %s", l)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no hostsChanged after a provider was added")
	}
}

// Signing in to GitHub CLI takes effect at once: a cached "signed out"
// is checked again before git is told to sign in.
func TestSignInTakesEffectAtOnce(t *testing.T) {
	sup := twoProviders()
	sup.hosts["github-cli"] = gitHosts{SignedIn: false, Hosts: []string{"github.com"}}
	cfg := testConfig(t, sup)
	gh, _ := hostFromPattern("github.com")
	if _, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err == nil {
		t.Fatal("token while signed out")
	}
	sup.mu.Lock()
	sup.hosts["github-cli"] = gitHosts{SignedIn: true, Account: "octo-lab", Hosts: []string{"github.com"}}
	sup.mu.Unlock()
	if tok, _, _, err := hostToken(context.Background(), cfg, gh, "github.com"); err != nil || tok != "gh-lab-token" {
		t.Fatalf("right after sign-in: %q %v", tok, err)
	}
}
