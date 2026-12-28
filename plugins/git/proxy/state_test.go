package main

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

const pastedTestToken = "lab-pasted-token-not-real"

func call(t *testing.T, cfg *config, method, params string) {
	t.Helper()
	if _, e := dispatch(rpcRequest{Method: method, Params: json.RawMessage(params)}, cfg); e != nil {
		t.Fatalf("%s %s: %s", method, params, e.Message)
	}
}

func stateFile(t *testing.T, cfg *config) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(cfg.store.dir, "proxy.json"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// oldStore opens a store on a state file as the version that kept tokens
// by row id alone wrote it.
func oldStore(t *testing.T, hosts []Host, tokens map[string]string) *store {
	t.Helper()
	dir := t.TempDir()
	b, err := json.Marshal(map[string]any{"hosts": hosts, "tokens": tokens, "localToken": "local"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "proxy.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := openStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

// Removing a host deletes its pasted token from the vault's disk, and a
// host added later with a name that gives the same row id gets nothing.
func TestRemoveHostDeletesItsToken(t *testing.T) {
	var hits atomic.Int32
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, pushDenied)
	call(t, cfg, "addHost", `{"pattern":"git.corp.com"}`)
	if err := cfg.store.pasteToken("git-corp-com", pastedTestToken); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stateFile(t, cfg), pastedTestToken) {
		t.Fatal("the token was not stored")
	}
	call(t, cfg, "removeHost", `{"id":"git-corp-com"}`)
	if disk := stateFile(t, cfg); strings.Contains(disk, pastedTestToken) || strings.Contains(disk, "git.corp.com") {
		t.Fatalf("the removed host is still on disk:\n%s", disk)
	}
	call(t, cfg, "addHost", `{"pattern":"git-corp.com"}`)
	hosts, _ := cfg.store.snapshot()
	if len(hosts) != 1 || hosts[0].ID != "git-corp-com" {
		t.Fatalf("hosts %+v", hosts)
	}
	if publicHost(hosts[0], cfg.store).HasPaste {
		t.Fatal("the new host shows a pasted token")
	}
	resp, body := lfsDo(t, cfg, http.MethodGet, px.URL+"/git-corp.com/o/r.git/info/refs?service=git-upload-pack", "")
	if resp.StatusCode != http.StatusServiceUnavailable || !strings.Contains(body, "git-corp.com") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	if hits.Load() != 0 {
		t.Fatal("a request went out for a host with no token")
	}
	// A reopened store agrees.
	st, err := openStore(cfg.store.dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.pastedFor(hosts[0], "git-corp.com") != "" {
		t.Fatal("a token came back after reopening")
	}
}

// Removing a host also drops what plugins answered for it.
func TestRemoveHostDropsCachedSignIns(t *testing.T) {
	sup := twoProviders()
	cfg := testConfig(t, sup)
	call(t, cfg, "addHost", `{"pattern":"github.com"}`)
	gh, _ := hostFromPattern("github.com")
	ctx := context.Background()
	if _, _, _, err := hostToken(ctx, cfg, gh, "github.com"); err != nil {
		t.Fatal(err)
	}
	call(t, cfg, "removeHost", `{"id":"github"}`)
	cfg.providers.mu.Lock()
	n := len(cfg.providers.creds)
	cfg.providers.mu.Unlock()
	if n != 0 {
		t.Fatalf("%d cached credentials left after the host was removed", n)
	}
}

// A secret that arrives after its host was removed is not stored, for
// that host or for one added since.
func TestSecretForARemovedHostIsNotStored(t *testing.T) {
	cfg := testConfig(t, nil)
	call(t, cfg, "addHost", `{"pattern":"git.corp.com"}`)
	call(t, cfg, "prepareSecret", `{"id":"git-corp-com"}`)
	call(t, cfg, "removeHost", `{"id":"git-corp-com"}`)
	call(t, cfg, "addHost", `{"pattern":"git-corp.com"}`)
	a, b := net.Pipe()
	done := make(chan struct{})
	go func() { handleSecret(b, cfg); close(done) }()
	msg := append([]byte{0, 0, 0, byte(len(pastedTestToken))}, pastedTestToken...)
	if _, err := a.Write(msg); err != nil {
		t.Fatal(err)
	}
	reply := make([]byte, 8)
	n, _ := a.Read(reply)
	_ = a.Close()
	<-done
	if string(reply[:n]) != "err\n" {
		t.Fatalf("reply %q", reply[:n])
	}
	if strings.Contains(stateFile(t, cfg), pastedTestToken) {
		t.Fatal("the secret was stored")
	}
	if err := cfg.store.pasteToken("gone", pastedTestToken); err == nil {
		t.Fatal("a token was stored for a host that is not in the vault")
	}
}

// A token is used only for the hosts its row named when it was pasted.
// A name the row gains later, even one that gives the same row id, does
// not get it until the person pastes again.
func TestPastedTokenIsOnlyForItsHosts(t *testing.T) {
	var got atomic.Value
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { got.Store(r.Host + " " + r.Header.Get("Authorization")) }, pushDenied, "git.corp.com")
	// An older app merged host names into the row with the same id.
	call(t, cfg, "setHosts", `{"hosts":["git-corp.com"]}`)
	hosts, _ := cfg.store.snapshot()
	if len(hosts) != 1 || len(hosts[0].Patterns) != 2 {
		t.Fatalf("hosts %+v", hosts)
	}
	row := hosts[0]
	if cfg.store.pastedFor(row, "git.corp.com") != lfsTestToken {
		t.Fatal("the host the token was pasted for lost it")
	}
	if tok := cfg.store.pastedFor(row, "git-corp.com"); tok != "" {
		t.Fatal("another host got the token")
	}
	if tok := cfg.store.pastedFor(Host{ID: row.ID, Patterns: []string{"*.corp.com"}}, "git.corp.com"); tok != "" {
		t.Fatal("a row without the host got the token")
	}
	resp, body := lfsDo(t, cfg, http.MethodGet, px.URL+"/git-corp.com/o/r.git/info/refs?service=git-upload-pack", "")
	if resp.StatusCode != http.StatusServiceUnavailable || got.Load() != nil {
		t.Fatalf("status %d %s, host saw %v", resp.StatusCode, body, got.Load())
	}
	resp, _ = lfsDo(t, cfg, http.MethodGet, px.URL+"/git.corp.com/o/r.git/info/refs?service=git-upload-pack", "")
	if resp.StatusCode != 200 || got.Load() != "git.corp.com "+lfsTestAuth {
		t.Fatalf("status %d, host saw %v", resp.StatusCode, got.Load())
	}
	// Pasting again is for every host the row names now.
	if err := cfg.store.pasteToken(row.ID, pastedTestToken); err != nil {
		t.Fatal(err)
	}
	if cfg.store.pastedFor(row, "git-corp.com") != pastedTestToken || cfg.store.pastedFor(row, "git.corp.com") != pastedTestToken {
		t.Fatal("the token pasted again is not used for the row's hosts")
	}
	// A *.domain row's token is for the names the pattern covers.
	wild := Host{ID: "example-com", Name: customName, Patterns: []string{"*.example.com"}, Token: tokenPaste, Push: pushDenied}
	if err := cfg.store.setHosts([]Host{wild}); err != nil {
		t.Fatal(err)
	}
	if err := cfg.store.pasteToken(wild.ID, pastedTestToken); err != nil {
		t.Fatal(err)
	}
	if cfg.store.pastedFor(wild, "a.example.com") != pastedTestToken || cfg.store.pastedFor(wild, "example.com") != "" || cfg.store.pastedFor(wild, "a.b.example.com") != "" {
		t.Fatal("wildcard binding")
	}
}

// A token stored by the version that kept only the row id keeps working
// when its row names one host, and is then bound to that host on disk.
func TestOldTokenWithOneHostKeepsWorking(t *testing.T) {
	corp, _ := hostFromPattern("git.corp.com")
	azure := defaultHosts([]string{"dev.azure.com", "*.visualstudio.com"})[0]
	st := oldStore(t, []Host{corp, azure}, map[string]string{"git-corp-com": pastedTestToken, "azure-devops": "lab-azure-pat"})
	if st.pastedFor(corp, "git.corp.com") != pastedTestToken || !st.hasPaste(corp) || st.pasteAgain(corp.ID) {
		t.Fatal("the token of a row with one host was not kept")
	}
	// Azure DevOps' two names are one service with one row.
	if st.pastedFor(azure, "dev.azure.com") != "lab-azure-pat" || st.pastedFor(azure, "org.visualstudio.com") != "lab-azure-pat" || st.pasteAgain(azure.ID) {
		t.Fatal("the Azure DevOps token was not kept")
	}
	var disk diskState
	b, _ := os.ReadFile(filepath.Join(st.dir, "proxy.json"))
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatal(err)
	}
	if strings.Join(disk.TokenHosts["git-corp-com"], ",") != "git.corp.com" || len(disk.TokenHosts["azure-devops"]) != 2 || disk.LocalToken != "local" {
		t.Fatalf("state after first run: %s", b)
	}
	// From then on the token follows the host, not the row id.
	if st.pastedFor(Host{ID: "git-corp-com", Patterns: []string{"git-corp.com"}}, "git-corp.com") != "" {
		t.Fatal("another host with the same row id got the token")
	}
}

// An old token whose host was removed before the upgrade is deleted on
// the first run, so a host added later cannot get it.
func TestOldTokenWithoutAHostIsDeleted(t *testing.T) {
	gh, _ := hostFromPattern("github.com")
	st := oldStore(t, []Host{gh}, map[string]string{"git-corp-com": pastedTestToken})
	b, _ := os.ReadFile(filepath.Join(st.dir, "proxy.json"))
	if strings.Contains(string(b), pastedTestToken) {
		t.Fatalf("the token of a removed host is still on disk:\n%s", b)
	}
	if st.pasteAgain("git-corp-com") {
		t.Fatal("a row that does not exist is marked")
	}
	look, _ := hostFromPattern("git-corp.com")
	if err := st.setHosts([]Host{gh, look}); err != nil {
		t.Fatal(err)
	}
	if st.pastedFor(look, "git-corp.com") != "" || st.hasPaste(look) {
		t.Fatal("a host added later got the old token")
	}
}

// An old token whose row names several hosts could belong to any of
// them: it is used for none, deleted, and the person is told to set it
// again, on the tab and by git.
func TestOldTokenWithSeveralHostsIsSetAgain(t *testing.T) {
	row := Host{ID: "git-corp-com", Name: customName, Patterns: []string{"git.corp.com", "git-corp.com"}, Token: tokenAuto, Push: pushDenied}
	twice := Host{ID: "dup", Name: customName, Patterns: []string{"one.example.com"}, Token: tokenPaste, Push: pushDenied}
	twice2 := twice
	twice2.Patterns = []string{"two.example.com"}
	st := oldStore(t, []Host{row, twice, twice2}, map[string]string{"git-corp-com": pastedTestToken, "dup": pastedTestToken})
	b, _ := os.ReadFile(filepath.Join(st.dir, "proxy.json"))
	if strings.Contains(string(b), pastedTestToken) {
		t.Fatalf("the token is still on disk:\n%s", b)
	}
	cfg := &config{store: st, providers: newProviders(nil, nil)}
	for _, tc := range []struct {
		h    Host
		host string
	}{{row, "git.corp.com"}, {row, "git-corp.com"}, {twice, "one.example.com"}, {twice2, "two.example.com"}} {
		tok, _, _, err := hostToken(context.Background(), cfg, tc.h, tc.host)
		if tok != "" || err == nil || !strings.Contains(err.Error(), "set the token again on Git's Hosts tab") {
			t.Fatalf("%s: token %q err %v", tc.host, tok, err)
		}
		if v := publicHost(tc.h, st); v.HasPaste || !v.PasteAgain {
			t.Fatalf("%s: view %+v", tc.host, v)
		}
	}
	// The mark survives a restart and goes when the token is set again.
	st, err := openStore(st.dir)
	if err != nil {
		t.Fatal(err)
	}
	if !st.pasteAgain(row.ID) {
		t.Fatal("the mark was lost on reopening")
	}
	if err := st.pasteToken(row.ID, "lab-second-token"); err != nil {
		t.Fatal(err)
	}
	if st.pasteAgain(row.ID) || st.pastedFor(row, "git.corp.com") != "lab-second-token" || st.pastedFor(row, "git-corp.com") != "lab-second-token" {
		t.Fatal("setting the token again did not take")
	}
}

// With a provider signed out, the dropped token is what the person is
// told about: it was what served the host before.
func TestSetAgainIsSaidBeforeSignIn(t *testing.T) {
	sup := twoProviders()
	sup.hosts["github-cli"] = gitHosts{SignedIn: false, Hosts: []string{"github.com", "github.example.com"}}
	row := Host{ID: "github", Name: "GitHub", Patterns: []string{"github.com", "github.example.com"}, Token: tokenAuto, Push: pushDenied}
	st := oldStore(t, []Host{row}, map[string]string{"github": pastedTestToken})
	cfg := testConfig(t, sup)
	cfg.store = st
	_, _, _, err := hostToken(context.Background(), cfg, row, "github.com")
	if err == nil || !strings.Contains(err.Error(), "set the token again") {
		t.Fatalf("err %v", err)
	}
}

// The row that names a host exactly decides, wherever a *.domain row
// that also covers it is in the list: its off and push switches hold,
// and its token is the one used.
func TestExactRowDecidesBeforeAWildcardRow(t *testing.T) {
	wild := Host{ID: "wild", Name: customName, Patterns: []string{"*.example.com"}, Token: tokenPaste, Push: pushAllow}
	exact, _ := hostFromPattern("prod.example.com")
	exact.Token = tokenPaste
	for _, order := range [][]Host{{wild, exact}, {exact, wild}} {
		if h, ok := lookupHost(order, "PROD.example.com"); !ok || h.ID != exact.ID {
			t.Fatalf("lookup gave %+v", h)
		}
		if h, ok := lookupHost(order, "dev.example.com"); !ok || h.ID != "wild" {
			t.Fatalf("lookup of another name gave %+v", h)
		}
		if d := decide("POST", "/prod.example.com/o/r.git/git-receive-pack", "", order); d.Code != http.StatusForbidden || !strings.Contains(d.Reason, "pushing to prod.example.com is turned off") {
			t.Fatalf("push to a push-denied host: %d %s", d.Code, d.Reason)
		}
		if d := decide("POST", "/dev.example.com/o/r.git/git-receive-pack", "", order); d.Code != 0 {
			t.Fatalf("push to a host of the wildcard row: %d %s", d.Code, d.Reason)
		}
		off := exact
		off.Off = true
		swapped := []Host{wild, off}
		if order[0].ID == exact.ID {
			swapped = []Host{off, wild}
		}
		if d := decide("GET", "/prod.example.com/o/r.git/info/refs", "git-upload-pack", swapped); d.Code != http.StatusForbidden || !strings.Contains(d.Reason, "turned off") {
			t.Fatalf("a host that is off: %d %s", d.Code, d.Reason)
		}
	}

	// Through the proxy: the wildcard row's token never goes to a host
	// whose own row is off, and the exact row's own token is the one sent.
	var seen atomic.Value
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { seen.Store(r.Header.Get("Authorization")) }, pushAllow, "*.example.com", "prod.example.com")
	hosts, _ := cfg.store.snapshot()
	if err := cfg.store.pasteToken(hosts[1].ID, pastedTestToken); err != nil {
		t.Fatal(err)
	}
	resp, _ := lfsDo(t, cfg, http.MethodGet, px.URL+"/prod.example.com/o/r.git/info/refs?service=git-upload-pack", "")
	if a, _ := seen.Load().(string); resp.StatusCode != 200 || a == lfsTestAuth || a == "" {
		t.Fatalf("status %d, the host saw %q, want the exact row's token", resp.StatusCode, a)
	}
	seen = atomic.Value{}
	call(t, cfg, "setHostOn", `{"id":"`+hosts[1].ID+`","on":false}`)
	resp, body := lfsDo(t, cfg, http.MethodGet, px.URL+"/prod.example.com/o/r.git/info/refs?service=git-upload-pack", "")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "turned off on Git's Hosts tab") || seen.Load() != nil {
		t.Fatalf("status %d %s, the host saw %v", resp.StatusCode, body, seen.Load())
	}
}
