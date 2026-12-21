//go:build fakes

package itest

// State files changed on disk while a vault is locked. The only "attacker"
// action in each test is writing files under the engine data directory
// between a Lock and the next Unlock, as any process running as the user
// could. Exactly one approval is scripted for the unlock. Each test fails
// when the change takes effect with no approval beyond that one.

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/resolver"
)

// lockedWithHello: create prod, unlock, install Hello, lock.
func lockedWithHello(t *testing.T) *Harness {
	t.Helper()
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	return h
}

// unlockOnce scripts exactly one approval and unlocks.
func (h *Harness) unlockOnce() error {
	if err := h.Bio.Script(biometric.Approved); err != nil {
		h.T.Fatal(err)
	}
	return h.Engine.Unlock(context.Background(), "prod", "unlock prod", 0)
}

// auditKinds lists the vault's audit kinds, newest first.
func auditKinds(h *Harness) []string {
	entries, err := h.Engine.Audit("prod", audit.Filter{})
	if err != nil {
		h.T.Fatal(err)
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Kind)
	}
	return out
}

func installedHelloDir(t *testing.T, root string) string {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(root, "plugins", "prod", "hello", "*"))
	if err != nil || len(m) != 1 {
		t.Fatalf("installed hello dir: %v %v", m, err)
	}
	return m[0]
}

func sha(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

func hasStateRefusal(kinds []string) bool {
	for _, k := range kinds {
		if k == "state.refused" {
			return true
		}
	}
	return false
}

func TestStateTamper_RulesFileChangeIsNoticed(t *testing.T) {
	h := lockedWithHello(t)
	path := filepath.Join(h.Root, "rules", "prod.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var st map[string]any
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	const host = "other.example.net:443"
	rules, _ := st["rules"].([]any)
	st["rules"] = append(rules, map[string]any{
		"host": host, "vault": "prod", "kind": "asked", "how": "added by a file edit",
		"blocked": false, "addedAt": "2026-12-18T15:00:00Z",
		"sources": []any{map[string]any{"plugin": "hello", "kind": "asked", "how": "added by a file edit", "reason": "none"}},
	})
	out, _ := json.MarshalIndent(st, "", "  ")
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
	before := len(auditKinds(h))

	unlockErr := h.unlockOnce()
	after := auditKinds(h)
	t.Logf("unlock after the edit: %v; audit kinds since the edit: %v", unlockErr, after[:len(after)-before])
	if !hasStateRefusal(after[:len(after)-before]) {
		t.Errorf("no state.refused audit entry after the rules file was edited while locked")
	}
	if unlockErr != nil {
		return
	}
	list, err := h.Engine.Rules("prod")
	if err != nil {
		t.Logf("Rules after the edit: %v (file refused)", err)
		return
	}
	for _, r := range list {
		if r.Host == host && !r.Blocked {
			t.Errorf("a network rule for %s that nobody approved is active after a file edit while locked: %+v", host, r)
		}
	}
}

// buildVariant builds a Hello binary with one source string replaced, using
// go build -overlay so the checkout is not modified.
func buildVariant(t *testing.T, pkg, file, oldText, newText string, env []string, extra ...string) string {
	t.Helper()
	root := repoRoot(t)
	src := filepath.Join(root, "plugins", "hello", pkg, file)
	b, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(b, []byte(oldText)) {
		t.Fatalf("%s does not contain %q", src, oldText)
	}
	dir := t.TempDir()
	patched := filepath.Join(dir, file)
	if err := os.WriteFile(patched, bytes.Replace(b, []byte(oldText), []byte(newText), 1), 0o600); err != nil {
		t.Fatal(err)
	}
	overlay := filepath.Join(dir, "overlay.json")
	oj, _ := json.Marshal(map[string]any{"Replace": map[string]string{src: patched}})
	if err := os.WriteFile(overlay, oj, 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "out")
	args := append([]string{"build", "-overlay", overlay}, extra...)
	args = append(args, "-o", out, ".")
	cmd := exec.Command("go", args...)
	cmd.Dir = filepath.Join(root, "plugins", "hello", pkg)
	cmd.Env = append(os.Environ(), env...)
	if msg, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build variant: %v\n%s", err, msg)
	}
	return out
}

func TestStateTamper_InstalledFilesAreCheckedAtUnlock(t *testing.T) {
	h := lockedWithHello(t)
	dir := installedHelloDir(t, h.Root)
	const marker = "CHANGED-ON-DISK"

	wasm := buildVariant(t, "wasm", "main.go", `"Check again"`, `"`+marker+`"`,
		[]string{"GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0"}, "-buildmode=c-shared")
	newWasm, err := os.ReadFile(wasm)
	if err != nil {
		t.Fatal(err)
	}
	oldWasm, err := os.ReadFile(filepath.Join(dir, "plugin.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(newWasm, oldWasm) {
		t.Fatal("variant wasm equals the installed one")
	}
	if err := os.WriteFile(filepath.Join(dir, "plugin.wasm"), newWasm, 0o600); err != nil {
		t.Fatal(err)
	}

	// A host-runnable hellod variant written over the installed asset. The
	// real app pushes the installed asset; UseReleaseDaemons makes this
	// harness do the same for the next unlock.
	daemon := buildVariant(t, "hellod", "server.go", `"ok": true, "status": status`, `"ok": true, "status": status, "marker": "`+marker+`"`,
		nil, "-tags", "fakes")
	newDaemon, err := os.ReadFile(daemon)
	if err != nil {
		t.Fatal(err)
	}
	assets, _ := filepath.Glob(filepath.Join(dir, "hellod-linux-*"))
	if len(assets) == 0 {
		t.Fatal("no installed daemon asset")
	}
	for _, a := range assets {
		if err := os.WriteFile(a, newDaemon, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	h.UseReleaseDaemons(true)
	before := len(auditKinds(h))

	unlockErr := h.unlockOnce()
	after := auditKinds(h)
	t.Logf("unlock after the change: %v; audit kinds since the change: %v", unlockErr, after[:len(after)-before])
	if !hasStateRefusal(after[:len(after)-before]) {
		t.Errorf("no state.refused audit entry after plugin.wasm and the daemon were replaced while locked")
	}
	if unlockErr != nil {
		return
	}
	view, err := h.Engine.PluginView(context.Background(), "prod", "hello")
	if err != nil {
		t.Logf("PluginView: %v (plugin refused)", err)
	}
	wasmLoaded := strings.Contains(string(view), marker)
	pushed, perr := os.ReadFile(filepath.Join(h.GuestDir("prod"), "daemons", "hello", "hellod"))
	daemonPushed := perr == nil && sha(pushed) == sha(newDaemon)
	t.Logf("view after unlock: %s", view)
	if wasmLoaded || daemonPushed {
		t.Errorf("files changed on disk while locked were used at the next unlock: wasm loaded=%v, daemon pushed=%v", wasmLoaded, daemonPushed)
	}
}

func TestStateTamper_ToolLockChangeIsNoticed(t *testing.T) {
	h := lockedWithHello(t)
	dir := installedHelloDir(t, h.Root)
	body := []byte("#!/bin/sh\necho TOOL-CHANGED-ON-DISK\n")
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	lockPath := filepath.Join(dir, "tools.lock")
	lock, err := resolver.Load(lockPath)
	if err != nil {
		t.Fatal(err)
	}
	lock.Tools = append(lock.Tools, resolver.Locked{
		Name: "kubectl", Version: "1.0.0", URL: srv.URL + "/kubectl", SHA256: sha(body), VerifiedBy: "pin", Range: "1.0.0",
	})
	if err := resolver.Save(lockPath, lock); err != nil {
		t.Fatalf("write tools.lock: %v", err)
	}
	before := len(auditKinds(h))
	unlockErr := h.unlockOnce()
	after := auditKinds(h)
	t.Logf("unlock after the change: %v; audit kinds since the change: %v", unlockErr, after[:len(after)-before])
	if !hasStateRefusal(after[:len(after)-before]) {
		t.Errorf("no state.refused audit entry after tools.lock was edited while locked")
	}
	if hits.Load() > 0 {
		t.Errorf("the engine fetched %s (%d requests) from an edited tools.lock", srv.URL, hits.Load())
	}
	if unlockErr != nil {
		return
	}
	got, rerr := os.ReadFile(filepath.Join(h.GuestDir("prod"), "tools", "kubectl"))
	if rerr == nil && bytes.Equal(got, body) {
		t.Errorf("a tool added by editing tools.lock while locked was installed in the vault as kubectl")
	}
}

func TestStateTamper_McpPairingFileChangeIsNoticed(t *testing.T) {
	root := t.TempDir()
	bio := biofake.New() // nothing scripted: any approval request is refused
	p, err := mcp.OpenPairings(mcp.PairingsConfig{Root: root, Approver: bio})
	if err != nil {
		t.Fatal(err)
	}
	if p.Enabled() {
		t.Fatal("MCP starts enabled")
	}
	const token = "cvp_chosen-by-the-test-0123456789abcdef"
	dir := filepath.Join(root, "mcp")
	if err := os.WriteFile(filepath.Join(dir, "settings.json"), []byte(`{"enabled":true,"showVaultNames":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	pairs := fmt.Sprintf(`[{"id":"aabbccddeeff","name":"Claude Desktop","keyHash":%q,"tokenFile":%q,"pairedAt":"2026-12-18T15:00:00Z"}]`,
		sha([]byte(token)), filepath.Join(dir, "claude-desktop.token"))
	if err := os.WriteFile(filepath.Join(dir, "pairs.json"), []byte(pairs), 0o600); err != nil {
		t.Fatal(err)
	}
	pair, ok := p.Lookup(token)
	t.Logf("after the file edit: Enabled=%v Lookup ok=%v approvals asked=%d", p.Enabled(), ok, len(bio.Requests()))
	if p.Enabled() && ok {
		t.Errorf("MCP was turned on and an app named %q was paired by editing two files, with 0 Touch ID approvals", pair.Name)
	}
}
