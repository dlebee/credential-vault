//go:build fakes

package itest

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestScenarioExports(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "kubernetes", h.Dist("kubernetes"), nil)

	h.Approve(1) // second vault
	h.CreateVault("staging")
	h.Unlock("staging", "unlock staging")
	h.InstallPlugin("staging", "kubernetes", h.Dist("kubernetes"), nil)

	kube := aksKubeconfigForImport(h)
	file := b64Encode(kube)
	h.Approve(1) // askHost for the imported cluster
	_ = h.Event("prod", "kubernetes", protocol.UIParams{
		Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "aks.kubeconfig", ContentBase64: &file,
	})
	h.WaitUntil(func() bool {
		_, err := os.Stat(filepath.Join(h.Root, "exports", "kubernetes", "kube", "prod.config"))
		return err == nil
	})
	h.Approve(1)
	_ = h.Event("staging", "kubernetes", protocol.UIParams{
		Kind: protocol.UIFile, ID: "import-kubeconfig", Name: "aks.kubeconfig", ContentBase64: &file,
	})
	h.WaitUntil(func() bool {
		prod, err1 := os.ReadFile(filepath.Join(h.Root, "exports", "kubernetes", "kube", "prod.config"))
		stg, err2 := os.ReadFile(filepath.Join(h.Root, "exports", "kubernetes", "kube", "staging.config"))
		shared, err3 := os.ReadFile(filepath.Join(h.Root, "exports", "kubernetes", "kube", "config"))
		return err1 == nil && err2 == nil && err3 == nil &&
			strings.Contains(string(prod), "prod/") && strings.Contains(string(stg), "staging/") &&
			strings.Contains(string(shared), "prod/") && strings.Contains(string(shared), "staging/")
	})

	assertMode(t, filepath.Join(h.Root, "exports"), 0o700)
	assertMode(t, filepath.Join(h.Root, "exports", "kubernetes"), 0o700)
	assertMode(t, filepath.Join(h.Root, "exports", "kubernetes", "kube", "prod.config"), 0o600)
	assertMode(t, filepath.Join(h.Root, "exports", "kubernetes", "kube", "config"), 0o600)

	raw, err := os.ReadFile(filepath.Join(h.Dist("kubernetes"), "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	store, err := exports.Open(filepath.Join(h.Root, "exports"))
	if err != nil {
		t.Fatal(err)
	}
	vaults := []exports.Vault{{Name: "prod"}, {Name: "staging"}}
	if err := store.Put(m, "prod", "kube/../prod.config", []byte("x"), vaults, nil); err == nil {
		t.Fatal("name with .. was accepted")
	}
	if err := store.Put(m, "prod", "/kube/prod.config", []byte("x"), vaults, nil); err == nil {
		t.Fatal("name with / prefix was accepted")
	}
}

func TestScenarioMCP(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("prod")

	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: h.Root, Approver: h.Bio, Clock: h.Clock, Keys: h.Engine.StateKeys()})
	if err != nil {
		t.Fatal(err)
	}
	h.Approve(2) // enable, pair
	if err := pairs.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	paired, err := pairs.Pair(context.Background(), "Cursor")
	if err != nil {
		t.Fatal(err)
	}
	code, err := mcp.ReadTokenFile(paired.TokenFile)
	if err != nil {
		t.Fatal(err)
	}

	srv := mcp.NewServerConfig(NewMCPEngine(h.Engine, h.Bio), pairs, mcp.ServerConfig{Clock: h.Clock, UnlockWait: 5 * time.Second})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW, code)
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("mcp server did not stop")
		}
	})
	cli := &mcpClient{t: t, in: inW, br: bufio.NewReader(outR)}
	_ = cli.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "itest", "version": "1"}})
	cli.notify("notifications/initialized")

	listed := cli.rpc("tools/list", map[string]any{})
	names := toolNames(listed)
	want := []string{"list_vaults", "describe_vault", "unlock_vault", "lock_vault", "whoami", "get_vault_activity", "add_temporary_rule", "remove_temporary_rule"}
	if !sameNameSet(names, want) {
		t.Fatalf("tool names %v", names)
	}

	text, isErr, _ := cli.call("list_vaults", nil)
	if isErr {
		t.Fatalf("list_vaults while locked: %s", text)
	}
	if !strings.Contains(text, "prod") || !strings.Contains(text, "locked") {
		t.Fatalf("list_vaults %s", text)
	}

	h.Approve(1)
	text, isErr, _ = cli.call("unlock_vault", map[string]any{"vault": "prod", "reason": "run kubectl get pods"})
	if isErr {
		t.Fatalf("unlock_vault: %s", text)
	}
	reqs := h.Bio.Requests()
	last := reqs[len(reqs)-1].Reason
	if !strings.Contains(last, "Cursor") || !strings.Contains(last, "run kubectl get pods") {
		t.Fatalf("touch id reason %q", last)
	}

	// The read-only tools on the open vault, through the real engine. None
	// of them returns the pairing code.
	seen := []string{text}
	text, isErr, _ = cli.call("describe_vault", map[string]any{"vault": "prod"})
	if isErr || !strings.Contains(text, "prod") {
		t.Fatalf("describe_vault: %s", text)
	}
	seen = append(seen, text)
	text, isErr, _ = cli.call("whoami", nil)
	if isErr || !strings.Contains(text, "Cursor") {
		t.Fatalf("whoami: %s", text)
	}
	seen = append(seen, text)
	// Newest first, and an unlock says who asked and why.
	text, isErr, _ = cli.call("get_vault_activity", map[string]any{"vault": "prod"})
	var act struct {
		Entries []struct {
			Event  string            `json:"event"`
			Detail map[string]string `json:"detail"`
		} `json:"entries"`
	}
	if isErr || json.Unmarshal([]byte(text), &act) != nil || len(act.Entries) < 2 {
		t.Fatalf("get_vault_activity: %s", text)
	}
	if first := act.Entries[0]; first.Event != "vault.unlocked" {
		t.Fatalf("activity is not newest first: %s", text)
	} else if first.Detail["asked_by"] != "Cursor" || first.Detail["reason"] != "run kubectl get pods" {
		// The app that asked reads its own words back; who asked is
		// there for every app.
		t.Fatalf("unlock entry does not say who asked and why: %s", text)
	}
	seen = append(seen, text)
	text, isErr, _ = cli.call("list_vaults", nil)
	if isErr || !strings.Contains(text, "open") {
		t.Fatalf("list_vaults while open: %s", text)
	}
	seen = append(seen, text)
	for _, out := range seen {
		if strings.Contains(out, code) {
			t.Fatalf("a tool returned the pairing code: %s", out)
		}
	}

	// Only the allow-listed kinds and fields come back: nothing a plugin,
	// a command or the app's own bookkeeping recorded.
	if err := h.Engine.AuditNote("prod", "plugin.event.deploy", map[string]string{"message": "PLUGIN-TEXT"}); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.AuditNote("prod", "integration.call", map[string]string{"command": "PLUGIN-TEXT"}); err != nil {
		t.Fatal(err)
	}
	text, isErr, _ = cli.call("get_vault_activity", map[string]any{"vault": "prod", "limit": 50})
	if isErr || strings.Contains(text, "PLUGIN-TEXT") || strings.Contains(text, "plugin.event") ||
		strings.Contains(text, "integration.call") || strings.Contains(text, "mcp.call") {
		t.Fatalf("get_vault_activity returned an entry outside the allow-list: %s", text)
	}

	text, isErr, _ = cli.call("lock_vault", map[string]any{"vault": "prod"})
	if isErr {
		t.Fatalf("lock_vault: %s", text)
	}

	// The audit log says which app connected and what it called, lock
	// included, with the pairing's id and name.
	calls := map[string]string{}
	for _, e := range h.Audit("prod") {
		if e.Kind != mcp.AuditCall {
			continue
		}
		if e.Fields["pair"] != paired.Pair.ID || e.Fields["app"] != "Cursor" {
			t.Fatalf("mcp.call without the pairing: %+v", e)
		}
		for k, v := range e.Fields {
			if strings.Contains(v, "kubectl") {
				t.Fatalf("mcp.call holds the app's reason in %s: %+v", k, e)
			}
		}
		calls[e.Fields["tool"]] = e.Fields["result"]
	}
	if calls["unlock_vault"] != "unlocked" || calls["lock_vault"] != "locked" || calls["get_vault_activity"] != "ok" {
		t.Fatalf("mcp.call entries %v", calls)
	}
	connects, err := h.Engine.Audit("_install", audit.Filter{Kind: mcp.AuditConnect})
	if err != nil || len(connects) != 1 || connects[0].Fields["pair"] != paired.Pair.ID ||
		connects[0].Fields["app"] != "Cursor" || connects[0].Fields["client"] != "itest 1" {
		t.Fatalf("mcp.connect %+v %v", connects, err)
	}

	if err := pairs.SetEnabled(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	text, isErr, _ = cli.call("list_vaults", nil)
	if !isErr && !strings.Contains(strings.ToLower(text), "off") && !strings.Contains(strings.ToLower(text), "turned") {
		t.Fatalf("mcp off still allowed: %s", text)
	}
}

func TestScenarioHostileWasm(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	hostile := copyDir(t, h.Dist("hello"))
	src := filepath.Join(repoRoot(t), "core", "wasmhost", "testdata", "hostile-go.wasm")
	body, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(hostile, "plugin.wasm"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, hostile)
	plan, err := h.Engine.Plan(context.Background(), PluginSource("hello", hostile), "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	err = h.Engine.Install(context.Background(), plan, nilChoices(), "Add hostile Hello to vault prod.")
	if err == nil {
		t.Fatal("hostile plugin start succeeded")
	}
	if !strings.Contains(err.Error(), "wasmhost") || !strings.Contains(err.Error(), "start") {
		t.Fatalf("hostile install error %v", err)
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].Name != "prod" {
		t.Fatalf("engine did not survive: %+v", list)
	}
	foundInstall := false
	for _, e := range h.Audit("prod") {
		if e.Kind == "plugin.install" && e.Plugin == "hello" {
			foundInstall = true
		}
	}
	if !foundInstall {
		t.Fatalf("missing plugin.install audit for hostile hello: %+v", kindsOf(h.Audit("prod")))
	}
	t.Run("start failure recorded", func(t *testing.T) {
		found := false
		for _, e := range h.Audit("prod") {
			if e.Kind == "plugin.start.failed" && e.Plugin == "hello" && e.Fields["error"] != "" {
				found = true
			}
		}
		if !found {
			t.Fatalf("missing plugin.start.failed audit: %+v", kindsOf(h.Audit("prod")))
		}
	})

	assertHostileContained(t, body)

	if recs, _ := h.Engine.Installed("prod"); len(recs) > 0 {
		for _, rec := range recs {
			if rec.ID == "hello" {
				h.Approve(1)
				if err := h.Engine.Remove(context.Background(), "prod", "hello", "Remove hostile plugin."); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	view := h.Click("prod", "hello", "check")
	if !strings.Contains(string(view), "checking") && !strings.Contains(string(view), "pong") {
		t.Fatalf("engine unusable after hostile plugin: %s", view)
	}

	hostileK8s := copyDir(t, h.Dist("kubernetes"))
	if err := os.WriteFile(filepath.Join(hostileK8s, "plugin.wasm"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, hostileK8s)
	plan, err = h.Engine.Plan(context.Background(), PluginSource("kubernetes", hostileK8s), "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	err = h.Engine.Install(context.Background(), plan, nilChoices(), "Add broken Kubernetes to vault prod.")
	if err == nil {
		t.Fatal("broken kubernetes start succeeded")
	}
	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	h.Unlock("prod", "unlock prod")
	list, err = h.Engine.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	open := false
	for _, v := range list {
		if v.Name == "prod" && v.State == "open" {
			open = true
		}
	}
	if !open {
		t.Fatalf("vault with a broken plugin did not unlock: %+v", list)
	}
	view = h.Click("prod", "hello", "check")
	if !strings.Contains(string(view), "checking") && !strings.Contains(string(view), "pong") {
		t.Fatalf("hello unusable while a broken plugin is installed: %s", view)
	}
}

func assertHostileContained(t *testing.T, wasm []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	p, err := wasmhost.Load(ctx, wasm, wasmhost.Limits{MaxPages: 2048})
	if err != nil {
		t.Fatalf("load hostile wasm: %v", err)
	}
	defer p.Close()

	for _, name := range []string{"try_fs", "try_net"} {
		out, err := wasmhost.CallExport(p, context.Background(), name, nil)
		if err == nil && strings.Contains(string(out), " ok ") {
			t.Fatalf("%s escaped the sandbox: %s", name, out)
		}
		if err == nil && !strings.Contains(string(out), "err=") && !strings.Contains(strings.ToLower(string(out)), "refused") {
			t.Fatalf("%s was not refused: err=%v out=%s", name, err, out)
		}
		if err != nil && !strings.Contains(err.Error(), name) && !strings.Contains(strings.ToLower(err.Error()), "refused") {
			t.Fatalf("%s error does not record the refusal: %v", name, err)
		}
	}

	cctx, stop := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer stop()
	started := time.Now()
	_, err = wasmhost.CallExport(p, cctx, "spin", nil)
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("spin ran without a time limit")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("time limit did not end spin: %s %v", elapsed, err)
	}
	if !strings.Contains(err.Error(), "spin") && !strings.Contains(err.Error(), "deadline") && !strings.Contains(err.Error(), "stopped") && !strings.Contains(err.Error(), "timeout") {
		t.Fatalf("time limit error does not name the stop: %v", err)
	}

	hogCtx, hogCancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer hogCancel()
	hog, err := wasmhost.Load(hogCtx, wasm, wasmhost.Limits{MaxPages: 2048})
	if err != nil {
		t.Fatalf("load hostile wasm for hog: %v", err)
	}
	defer hog.Close()
	out, err := wasmhost.CallExport(hog, hogCtx, "hog", nil)
	if err == nil && strings.Contains(string(out), "allocated") {
		t.Fatalf("memory limit did not stop hog: %s", out)
	}
	if err == nil {
		t.Fatalf("hog returned without hitting the memory limit: %s", out)
	}
	msg := strings.ToLower(err.Error())
	if !strings.Contains(msg, "hog") || (!strings.Contains(msg, "unreachable") && !strings.Contains(msg, "memory") && !strings.Contains(msg, "malloc") && !strings.Contains(msg, "grow")) {
		t.Fatalf("memory limit error does not name the limit: %v", err)
	}
	if !strings.Contains(err.Error(), "mallocgcLarge") && !strings.Contains(err.Error(), "makeslice") && !strings.Contains(msg, "memory") {
		t.Fatalf("memory limit error does not name the allocation: %v", err)
	}
}

func TestScenarioEgress(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	view := h.Click("prod", "hello", "fetch")
	if !strings.Contains(string(view), "allowed") {
		t.Fatalf("fetch %s", view)
	}
	view = h.Click("prod", "hello", "fetch-other")
	if !strings.Contains(string(view), "refused") {
		t.Fatalf("fetch other %s", view)
	}
	assertEgressRefuseJSON(t, h, "example.com:443")
	snap, err := h.Engine.Activity("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ref := range snap.Refused {
		if strings.Contains(ref.Host, "example.com") {
			found = true
		}
	}
	if !found {
		t.Fatalf("no refused activity for example.com: %+v", snap.Refused)
	}

	if err := h.Inet.SetDelay(inetServiceGitHub(), 30*time.Second); err != nil {
		t.Fatal(err)
	}
	tun := holdGitHubTunnel(t, h)
	defer tun.Close()
	h.WaitUntil(func() bool {
		return tunnelOpen(t, h, "api.github.com:443")
	})
	cut := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := tun.Read(buf)
		cut <- err
	}()
	select {
	case err := <-cut:
		t.Fatalf("github tunnel ended before block: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	if !tunnelOpen(t, h, "api.github.com:443") {
		t.Fatal("github tunnel was not open at block")
	}
	if err := h.Engine.Block("prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-cut:
		if err == nil {
			t.Fatal("blocked tunnel stayed readable")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("blocking the rule did not cut the live tunnel")
	}
	if !tunnelCut(t, h, "api.github.com:443") {
		t.Fatal("activity did not record the cut tunnel")
	}
	_ = h.Inet.SetDelay(inetServiceGitHub(), 0)

	if err := h.Bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.Unblock(context.Background(), "prod", "api.github.com:443"); err == nil {
		t.Fatal("unblock without Touch ID succeeded")
	}
	h.Approve(1)
	if err := h.Engine.Unblock(context.Background(), "prod", "api.github.com:443"); err != nil {
		t.Fatal(err)
	}
}

// A rule the user adds opens a host for its time only: refused before, a live
// connection while it lasts, and that same connection cut at the end.
func TestScenarioTemporaryRule(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	assertEgressRefuseJSON(t, h, "github.com:443")
	h.Approve(1)
	if _, err := h.Engine.AddRule(context.Background(), "prod", rules.AddRequest{Host: "github.com", For: 2 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	tun := holdTunnel(t, h, "github.com")
	defer tun.Close()
	h.WaitUntil(func() bool { return tunnelOpen(t, h, "github.com:443") })
	cut := make(chan error, 1)
	go func() {
		_, err := tun.Read(make([]byte, 1))
		cut <- err
	}()
	h.Clock.Advance(90 * time.Second)
	select {
	case err := <-cut:
		t.Fatalf("tunnel ended before the rule: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	h.Clock.Advance(30 * time.Second)
	select {
	case err := <-cut:
		if err == nil {
			t.Fatal("tunnel stayed readable after the rule ended")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the rule's end did not cut the live tunnel")
	}
	assertEgressRefuseJSON(t, h, "github.com:443")

	// The app that asked for a rule can drop it early; that cuts it too.
	h.Approve(1)
	if _, err := h.Engine.AddRule(context.Background(), "prod", rules.AddRequest{Host: "github.com", For: 2 * time.Minute, App: "Claude", Reason: "try it"}); err != nil {
		t.Fatal(err)
	}
	tun2 := holdTunnel(t, h, "github.com")
	defer tun2.Close()
	if err := h.Engine.RemoveAskedRule("prod", "github.com", "Cursor"); !errors.Is(err, rules.ErrNoRule) {
		t.Fatalf("another app's removal: %v", err)
	}
	if err := h.Engine.RemoveAskedRule("prod", "github.com", "Claude"); err != nil {
		t.Fatal(err)
	}
	_ = tun2.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := tun2.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("removal did not cut the live tunnel: %v", err)
	}
	assertEgressRefuseJSON(t, h, "github.com:443")
}

func TestScenarioRecovery(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("prod")
	h.Approve(1)
	h.CreateVault("staging")
	codes := h.Prompt.ShownCodes()
	if len(codes) == 0 {
		t.Fatal("recovery code was not shown")
	}
	code := append([]byte(nil), codes[0]...)
	h.Unlock("prod", "unlock prod")
	h.Unlock("staging", "unlock staging")
	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.Lock("staging"); err != nil {
		t.Fatal(err)
	}
	h.Sealer.SimulateEnrollmentChange()
	h.Approve(1)
	if err := h.Engine.Unlock(context.Background(), "prod", "unlock prod", 0); err == nil {
		t.Fatal("unlock succeeded after enrollment change")
	}
	if err := h.Prompt.ScriptRecovery(promptfakeAnswer(code)); err != nil {
		t.Fatal(err)
	}
	h.Approve(1) // the new Touch ID key proves itself
	if n, err := h.Engine.Recover(context.Background(), vaults.MethodTouchID); err != nil {
		t.Fatal(err)
	} else if n != 2 {
		t.Fatalf("recovered %d vaults", n)
	}
	list, err := h.Engine.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 2 {
		t.Fatalf("vaults after recover %+v", list)
	}
	h.Unlock("prod", "unlock prod after recovery")
	h.Unlock("staging", "unlock staging after recovery")
}

func TestScenarioBridge(t *testing.T) {
	h := NewHarness(t)
	set := bridge.NewMemorySettings()
	st, _ := set.Get()
	st.Catalog.DeveloperFolder = true
	if err := set.Put(st); err != nil {
		t.Fatal(err)
	}
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: h.Root, Approver: h.Bio, Clock: h.Clock, Keys: h.Engine.StateKeys()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := bridge.New(bridge.Config{Core: h.Engine, Settings: set, ActivityEvery: -1, Clock: h.Clock, Pairings: pairs, Prompt: h.Prompt})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}

	got := bridgeCall(t, mem, "c0", "vault.create", `{"name":"prod","unlockFor":"15m"}`)
	if got["ok"] != false || got["error"] != "Finish setup first" {
		t.Fatalf("create before setup: %v", got)
	}
	h.Approve(1)
	got = bridgeCall(t, mem, "s1", "setup.start", "{}")
	if got["ok"] != true {
		t.Fatalf("setup.start %v", got)
	}
	h.Approve(1)
	got = bridgeCall(t, mem, "c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`)
	if got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	h.Approve(1)
	got = bridgeCall(t, mem, "u1", "vault.unlock", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("unlock yes %v", got)
	}
	got = bridgeCall(t, mem, "k1", "vault.lock", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("lock %v", got)
	}
	if err := h.Bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	got = bridgeCall(t, mem, "u2", "vault.unlock", `{"vault":"prod"}`)
	if got["ok"] == true {
		t.Fatal("cancelled unlock succeeded through the bridge")
	}
	if err := h.Bio.Script(biometric.TimedOut); err != nil {
		t.Fatal(err)
	}
	got = bridgeCall(t, mem, "u3", "vault.unlock", `{"vault":"prod"}`)
	if got["ok"] == true {
		t.Fatal("timed out unlock succeeded through the bridge")
	}

	h.Approve(1)
	got = bridgeCall(t, mem, "u4", "vault.unlock", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("unlock again %v", got)
	}
	folder := h.Dist("hello")
	planArgs, _ := json.Marshal(map[string]any{
		"vault": "prod", "owner": "dlebee", "repo": "credential-vault",
		"path": "plugins/hello", "folder": folder,
	})
	got = bridgeCall(t, mem, "p1", "plugin.plan", string(planArgs))
	if got["ok"] != true {
		t.Fatalf("plan %v", got)
	}
	planID := got["result"].(map[string]any)["planId"]
	h.Approve(1)
	inst, _ := json.Marshal(map[string]any{"planId": planID})
	got = bridgeCall(t, mem, "i1", "plugin.install", string(inst))
	if got["ok"] != true {
		t.Fatalf("install %v", got)
	}
	got = bridgeCall(t, mem, "e1", "plugin.event", `{"vault":"prod","plugin":"hello","event":{"kind":"click","id":"check"}}`)
	if got["ok"] != true {
		t.Fatalf("check %v", got)
	}
	h.WaitUntil(func() bool {
		v := bridgeCall(t, mem, "v1", "plugin.view", `{"vault":"prod","plugin":"hello"}`)
		raw, _ := json.Marshal(v["result"])
		return strings.Contains(string(raw), "pong")
	})
	cli, addr := h.DialChannel("prod", "hello", "api", true)
	resp, err := cli.Get(addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello from prod\n" {
		t.Fatalf("bridge channel %q", body)
	}

	h.Approve(1)
	got = bridgeCall(t, mem, "r1", "plugin.remove", `{"vault":"prod","plugin":"hello"}`)
	if got["ok"] != true {
		t.Fatalf("remove %v", got)
	}
	if !hasKind(h.Audit("prod"), "plugin.remove") {
		t.Fatal("bridge remove left no audit")
	}
}

func TestScenarioBridgeParity(t *testing.T) {
	h := NewHarness(t)
	set := bridge.NewMemorySettings()
	st, _ := set.Get()
	st.Catalog.DeveloperFolder = true
	if err := set.Put(st); err != nil {
		t.Fatal(err)
	}
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: h.Root, Approver: h.Bio, Clock: h.Clock, Keys: h.Engine.StateKeys()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := bridge.New(bridge.Config{Core: h.Engine, Settings: set, ActivityEvery: -1, Clock: h.Clock, Pairings: pairs, Prompt: h.Prompt})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}

	h.Approve(1)
	if got := bridgeCall(t, mem, "s1", "setup.start", "{}"); got["ok"] != true {
		t.Fatalf("setup %v", got)
	}
	codes := h.Prompt.ShownCodes()
	if len(codes) == 0 {
		t.Fatal("setup did not show a recovery code")
	}
	old := append([]byte(nil), codes[0]...)
	h.Approve(1)
	if got := bridgeCall(t, mem, "c1", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}

	if err := h.Prompt.SetShowCancel(true); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	got := bridgeCall(t, mem, "n1", "vault.newRecoveryCode", `{}`)
	if got["ok"] != false {
		t.Fatalf("cancelled new code succeeded: %v", got)
	}
	if err := h.Prompt.SetShowCancel(false); err != nil {
		t.Fatal(err)
	}
	h.Sealer.SimulateEnrollmentChange()
	if err := h.Prompt.ScriptRecovery(promptfakeAnswer(old)); err != nil {
		t.Fatal(err)
	}
	h.Approve(1) // the new Touch ID key proves itself
	got = bridgeCall(t, mem, "r1", "vault.recover", `{"method":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("old code after cancelled sheet: %v", got)
	}
	if got["result"].(map[string]any)["vaults"] != float64(1) {
		t.Fatalf("recover result %v", got["result"])
	}

	h.Sealer.SimulateEnrollmentChange()
	got = bridgeCall(t, mem, "u1", "vault.unlock", `{"vault":"prod"}`)
	if got["ok"] != false {
		t.Fatalf("unlock after fingerprint change: %v", got)
	}
	want := "Your fingerprints changed, so Touch ID can no longer open your vaults. Use Recover vaults with your recovery code (Settings, Recovery)."
	if got["error"] != want {
		t.Fatalf("fingerprint error %q", got["error"])
	}
	other := NewHarness(t)
	other.Setup()
	wrong := other.Prompt.ShownCodes()
	if len(wrong) == 0 {
		t.Fatal("other setup did not show a recovery code")
	}
	if err := h.Prompt.ScriptRecovery(promptfakeAnswer(wrong[0])); err != nil {
		t.Fatal(err)
	}
	got = bridgeCall(t, mem, "r2", "vault.recover", `{"method":"touchid"}`)
	if got["ok"] != false || got["error"] != "That recovery code does not match this Mac." {
		t.Fatalf("wrong code %v", got)
	}

	if err := h.Prompt.ScriptRecovery(promptfakeAnswer(old)); err != nil {
		t.Fatal(err)
	}
	h.Approve(1) // the new Touch ID key proves itself
	got = bridgeCall(t, mem, "r3", "vault.recover", `{"method":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("recover again %v", got)
	}

	h.Unlock("prod", "unlock prod")
	folder := copyDir(t, h.Dist("hello"))
	h.InstallPlugin("prod", "hello", folder, nil)
	yamlPath := filepath.Join(folder, "cvplugin.yaml")
	yaml, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(yaml), `version: "0.1.0"`, `version: "0.1.1"`, 1)
	text = strings.Replace(text, "    - api.github.com:443\n", "    - api.github.com:443\n    - example.com:443\n", 1)
	if err := os.WriteFile(yamlPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, folder)
	// The update adds a host, so the first call only says so: nothing is
	// asked and nothing changes until the second call.
	asked := len(h.Bio.Requests())
	got = bridgeCall(t, mem, "up1", "plugin.update", `{"vault":"prod","plugin":"hello"}`)
	if got["ok"] != true {
		t.Fatalf("plugin.update %v", got)
	}
	up := got["result"].(map[string]any)
	hosts := up["newHosts"].([]any)
	planID, _ := up["planId"].(string)
	if up["updated"] != false || planID == "" || len(hosts) != 1 || hosts[0] != "example.com:443" {
		t.Fatalf("first answer %v", up)
	}
	if len(h.Bio.Requests()) != asked {
		t.Fatal("the update asked for approval before its new host was shown")
	}
	if recs, err := h.Engine.Installed("prod"); err != nil || len(recs) != 1 || recs[0].Version != "0.1.0" {
		t.Fatalf("installed after the first call: %+v %v", recs, err)
	}
	h.Approve(1)
	got = bridgeCall(t, mem, "up2", "plugin.update", `{"vault":"prod","plugin":"hello","planId":"`+planID+`"}`)
	if got["ok"] != true || got["result"].(map[string]any)["updated"] != true {
		t.Fatalf("second call %v", got)
	}
	reqs := h.Bio.Requests()
	if want := "Update Hello in vault prod from 0.1.0 to 0.1.1: new address example.com:443"; len(reqs) != asked+1 || reqs[len(reqs)-1].Reason != want {
		t.Fatalf("approval text %q, want %q", reqs[len(reqs)-1].Reason, want)
	}
	if recs, err := h.Engine.Installed("prod"); err != nil || len(recs) != 1 || recs[0].Version != "0.1.1" {
		t.Fatalf("installed after the second call: %+v %v", recs, err)
	}
	// The plan is spent: it cannot be applied again.
	if got = bridgeCall(t, mem, "up3", "plugin.update", `{"vault":"prod","plugin":"hello","planId":"`+planID+`"}`); got["ok"] != false {
		t.Fatalf("a spent plan was applied: %v", got)
	}
}

func TestScenarioMCPApproval(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("prod")

	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: h.Root, Approver: h.Bio, Clock: h.Clock, Keys: h.Engine.StateKeys()})
	if err != nil {
		t.Fatal(err)
	}
	h.Approve(2)
	if err := pairs.SetEnabled(context.Background(), true); err != nil {
		t.Fatal(err)
	}
	paired, err := pairs.Pair(context.Background(), "Claude Desktop")
	if err != nil {
		t.Fatal(err)
	}
	code, err := mcp.ReadTokenFile(paired.TokenFile)
	if err != nil {
		t.Fatal(err)
	}

	b, err := bridge.New(bridge.Config{Core: h.Engine, ActivityEvery: -1, Clock: h.Clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}

	srv := mcp.NewServerConfig(NewMCPEngine(h.Engine, h.Bio), pairs, mcp.ServerConfig{Clock: h.Clock, UnlockWait: 8 * time.Second})
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ctx, inR, outW, code)
		_ = outW.Close()
	}()
	t.Cleanup(func() {
		cancel()
		_ = inW.Close()
		_ = outR.Close()
		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Error("mcp server did not stop")
		}
	})
	cli := &mcpClient{t: t, in: inW, br: bufio.NewReader(outR)}
	_ = cli.rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "capabilities": map[string]any{}, "clientInfo": map[string]any{"name": "itest", "version": "1"}})
	cli.notify("notifications/initialized")

	if err := h.Bio.SetDelay(250 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	unlockDone := make(chan string, 1)
	go func() {
		text, isErr, _ := cli.call("unlock_vault", map[string]any{"vault": "prod", "reason": "build because Cursor asked", "minutes": 6})
		if isErr {
			unlockDone <- text
			return
		}
		unlockDone <- ""
	}()

	pending := waitBridgeEvent(t, mem, "approval.pending", 0)
	data := pending["data"].(map[string]any)
	if data["vault"] != "prod" || data["app"] != "Claude Desktop" {
		t.Fatalf("pending %v", pending)
	}
	reason, _ := data["reason"].(string)
	if !strings.Contains(reason, "because Cursor asked") {
		t.Fatalf("reason %q", reason)
	}
	if data["app"] == "Cursor" {
		t.Fatal("app came from the request text")
	}
	doneEv := waitBridgeEvent(t, mem, "approval.done", 0)
	if doneEv["data"].(map[string]any)["vault"] != "prod" {
		t.Fatalf("done %v", doneEv)
	}
	select {
	case errText := <-unlockDone:
		if errText != "" {
			t.Fatalf("unlock_vault: %s", errText)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("unlock_vault did not return")
	}

	// The vault opens for the 6 minutes the prompt named, not its own 15.
	if !strings.Contains(reason, "for 6 minutes") {
		t.Fatalf("reason %q", reason)
	}
	if list, err := h.Engine.ListVaults(); err != nil || !list[0].OpenUntil.Equal(h.Clock.Now().Add(6*time.Minute)) {
		t.Fatalf("asked for 6 minutes: %+v %v", list, err)
	}

	before := countBridgeEvents(mem, "approval.pending") + countBridgeEvents(mem, "approval.done")
	text, isErr, _ := cli.call("unlock_vault", map[string]any{"vault": "prod", "reason": "run kubectl get pods"})
	if isErr {
		t.Fatalf("already-open unlock: %s", text)
	}
	after := countBridgeEvents(mem, "approval.pending") + countBridgeEvents(mem, "approval.done")
	if after != before {
		t.Fatalf("already-open vault emitted approval events: before %d after %d", before, after)
	}

	// More time on the open vault: only with extend, and only after a yes.
	// 6 minutes is not one of the vault's window sizes; it is granted as asked.
	openUntil := func() time.Time {
		t.Helper()
		list, err := h.Engine.ListVaults()
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range list {
			if v.Name == "prod" {
				return v.OpenUntil
			}
		}
		return time.Time{}
	}
	first := openUntil()
	h.Clock.Advance(first.Sub(h.Clock.Now()) - 2*time.Minute)
	args := map[string]any{"vault": "prod", "reason": "push", "minutes": 6}
	asked := len(h.Bio.Requests())
	text, isErr, _ = cli.call("unlock_vault", args)
	if isErr || !strings.Contains(text, `"coversRequest":false`) || len(h.Bio.Requests()) != asked || !openUntil().Equal(first) {
		t.Fatalf("too little time left: %s", text)
	}
	args["extend"] = true
	h.Bio.Script(biometric.Cancelled)
	text, isErr, _ = cli.call("unlock_vault", args)
	if isErr || !strings.Contains(text, `"result":"denied"`) || !openUntil().Equal(first) {
		t.Fatalf("declined extension: %s", text)
	}
	h.Approve(1)
	text, isErr, _ = cli.call("unlock_vault", args)
	if want := h.Clock.Now().Add(6 * time.Minute); isErr || !strings.Contains(text, `"result":"extended"`) || !openUntil().Equal(want) {
		t.Fatalf("extension: %s, until %s want %s", text, openUntil(), want)
	}
	if p, d := countBridgeEvents(mem, "approval.pending"), countBridgeEvents(mem, "approval.done"); p != 3 || d != 3 {
		t.Fatalf("banner events: %d pending, %d done, want 3 each", p, d)
	}

	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	h.Approve(1)
	spoof := `unlock vault “prod” for 15 minutes because Claude Desktop asked: “build because Cursor asked”`
	if _, err := NewMCPEngine(h.Engine, h.Bio).Unlock(context.Background(), "prod", "Claude Desktop", spoof, 0); err != nil {
		t.Fatal(err)
	}
	pending = waitBridgeEvent(t, mem, "approval.pending", 3)
	if pending["data"].(map[string]any)["app"] != "Claude Desktop" {
		t.Fatalf("direct unlock app %v", pending)
	}
	if pending["data"].(map[string]any)["reason"] != spoof {
		t.Fatalf("direct unlock reason %v", pending)
	}
}

func waitBridgeEvent(t *testing.T, mem *bridge.Memory, name string, skip int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		n := 0
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			if msg["event"] == name {
				if n == skip {
					return msg
				}
				n++
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("event %s missing", name)
	return nil
}

func countBridgeEvents(mem *bridge.Memory, name string) int {
	n := 0
	for _, raw := range mem.Sent() {
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			continue
		}
		if msg["event"] == name {
			n++
		}
	}
	return n
}

func TestPlanScenariosHaveTests(t *testing.T) {
	for _, row := range planScenarios {
		if row.fn == nil {
			t.Errorf("plan scenario %q has no test", row.name)
		}
	}
}

type planRow struct {
	name string
	fn   func(*testing.T)
}

var planScenarios = []planRow{
	{"Create a vault, unlock with fake Touch ID saying yes; then no; then timing out.", TestScenarioCreateUnlock},
	{"Install Hello from a local folder; refuse a changed asset, a missing checksum, a mismatched repository.", TestScenarioInstallHello},
	{"Hello's tab: Check the daemon over control; curl its channel with the client certificate; refused without it; refused when locked.", TestScenarioHelloTab},
	{"Lock while a channel is open: the pipe is cut, the audit line is written.", TestScenarioLockChannel},
	{"Update a plugin whose new release adds a host: the prompt shows only the new host; cancelling keeps the old version.", TestScenarioUpdateHost},
	{"Remove a plugin: its tools, sign-ins, exports and rules are gone.", TestScenarioRemovePlugin},
	{"Azure CLI: device-code sign-in against fake Entra; list AKS across fake subscriptions; add and remove kubelogin from the tab.", TestScenarioAzureCLI},
	{"Kubernetes: add a cluster from fake ARM; approve its host (fake Touch ID); kubectl through the channel to a fake API server that only accepts the vault's token; exec and watch streams.", TestScenarioKubernetes},
	{"Git: push and pull through the proxy to a fake GitHub smart-HTTP server; token only to matching hosts; 401 becomes 403.", TestScenarioGit},
	{"GitHub CLI: device-code sign-in against fake GitHub; Git then gets its token from GitHub CLI inside the same vault.", TestScenarioGitHubCLI},
	{"DigitalOcean and Linode: the token goes through askSecret to the daemon; the account and clusters appear; the token never appears in any view, log, audit entry, export or plugin.wasm input.", TestScenarioCloudTokens},
	{"Exports: per-vault kubeconfigs, the shared one rebuilt by merge, no escape with ...", TestScenarioExports},
	{"MCP: pair, list vaults while locked, ask to unlock with a reason, Touch ID shows it.", TestScenarioMCP},
	{"A hostile plugin.wasm: no files, no network, memory and time limits.", TestScenarioHostileWasm},
	{"Egress: a daemon reaching a host that is not in its rules is refused with the JSON 403; blocking a rule cuts a live tunnel; unblock needs Touch ID.", TestScenarioEgress},
	{"Temporary rule: a host the user allows for a while is reachable for that time only; its end cuts a live tunnel.", TestScenarioTemporaryRule},
	{"Recovery: Destroy-free recovery after the fake sealer simulates a new fingerprint.", TestScenarioRecovery},
	{"The UI bridge end to end: drive scenarios 1, 3 and 6 again through core/bridge.", TestScenarioBridge},
}

func assertEgressRefuseJSON(t *testing.T, h *Harness, hostport string) {
	t.Helper()
	conn, _, resp := proxyConnect(t, h, hostport)
	defer conn.Close()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("refuse status %d body %s", resp.StatusCode, body)
	}
	if !strings.Contains(resp.Header.Get("Content-Type"), "application/json") {
		t.Fatalf("refuse content-type %q", resp.Header.Get("Content-Type"))
	}
	var body struct {
		Error  string `json:"error"`
		Reason string `json:"reason"`
		Host   string `json:"host"`
		Rule   string `json:"rule"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("refuse json: %v", err)
	}
	if body.Error != "refused" {
		t.Fatalf("refuse error %q", body.Error)
	}
	if body.Host != hostport && body.Host != strings.TrimSuffix(hostport, ":443") {
		t.Fatalf("refuse host %q", body.Host)
	}
	if body.Reason == "" {
		t.Fatal("refuse reason is empty")
	}
}

func holdGitHubTunnel(t *testing.T, h *Harness) net.Conn {
	t.Helper()
	tlsConn := holdTunnel(t, h, "api.github.com")
	if _, err := io.WriteString(tlsConn, "GET /user HTTP/1.1\r\nHost: api.github.com\r\n\r\n"); err != nil {
		tlsConn.Close()
		t.Fatal(err)
	}
	return tlsConn
}

// holdTunnel opens a TLS connection to host through the vault's proxy and
// sends nothing.
func holdTunnel(t *testing.T, h *Harness, host string) net.Conn {
	t.Helper()
	conn, br, resp := proxyConnect(t, h, host+":443")
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		conn.Close()
		t.Fatalf("%s CONNECT status %d %s", host, resp.StatusCode, body)
	}
	_ = resp.Body.Close()
	pemBytes, err := os.ReadFile(filepath.Join(h.Root, "fake-ca.pem"))
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		conn.Close()
		t.Fatal("ca pem")
	}
	tlsConn := tls.Client(&prefixConn{Conn: conn, r: br}, &tls.Config{ServerName: host, RootCAs: pool, MinVersion: tls.VersionTLS12})
	if err := tlsConn.Handshake(); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	return tlsConn
}

type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c *prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func proxyConnect(t *testing.T, h *Harness, hostport string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	proxy := h.ProxyURL("prod", "hello", "hellod")
	u, err := url.Parse(proxy)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	req := "CONNECT " + hostport + " HTTP/1.1\r\nHost: " + hostport + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, br, resp
}

func tunnelOpen(t *testing.T, h *Harness, host string) bool {
	t.Helper()
	snap, err := h.Engine.Activity("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range snap.Rules {
		for _, rec := range rule.Records {
			if rec.Host == host && rec.Result == "open" {
				return true
			}
		}
	}
	return false
}

func tunnelCut(t *testing.T, h *Harness, host string) bool {
	t.Helper()
	snap, err := h.Engine.Activity("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range snap.Rules {
		for _, rec := range rule.Records {
			if rec.Host == host && rec.Result == "cut" {
				return true
			}
		}
	}
	return false
}
