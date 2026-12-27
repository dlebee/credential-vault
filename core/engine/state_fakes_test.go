//go:build fakes

package engine_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/vaults"
)

// Each test writes files under the data folder the way another process of
// the same user could, then checks that the change is refused with an
// audit entry, and that the app's own writes keep working.

func lockedHello(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	return h
}

func (h *harness) unlockWith(n int) error {
	h.t.Helper()
	h.approve(n)
	return h.eng.Unlock(context.Background(), "prod", "unlock prod", 0)
}

// refusals returns the state.refused entries of vault's log; "_install"
// is the installation log, where app-wide files are reported.
func (h *harness) refusals(vault string) []audit.Entry {
	h.t.Helper()
	entries, err := h.eng.Audit(vault, audit.Filter{Kind: statemac.KindRefused})
	if err != nil {
		h.t.Fatal(err)
	}
	return entries
}

func editJSON(t *testing.T, path string, edit func(map[string]any)) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var v map[string]any
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	edit(v)
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, out, 0o600); err != nil {
		t.Fatal(err)
	}
}

func helloDir(t *testing.T, root string) string {
	t.Helper()
	m, _ := filepath.Glob(filepath.Join(root, "plugins", "prod", "hello", "*"))
	if len(m) != 1 {
		t.Fatalf("installed hello: %v", m)
	}
	return m[0]
}

func pluginRunning(t *testing.T, eng *engine.Engine) bool {
	t.Helper()
	view, err := eng.PluginView(context.Background(), "prod", "hello")
	return err == nil && strings.Contains(string(view), "pong from prod")
}

func TestStateVaultSettingsEditIsRefused(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(map[string]any)
	}{
		{"longer window", func(v map[string]any) { v["unlockFor"] = "2h0m0s" }},
		{"shells on", func(v map[string]any) { v["shells"] = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := lockedHello(t)
			editJSON(t, filepath.Join(h.root, "vaults", "prod", "vault.json"), tc.edit)
			err := h.unlockWith(1)
			if !statemac.IsRefused(err) {
				t.Fatalf("unlock after editing vault.json: %v, want a refusal", err)
			}
			if len(h.refusals("prod")) == 0 {
				t.Fatal("no state.refused audit entry")
			}
			if v, _ := h.eng.ListVaults(); v[0].State != "locked" {
				t.Fatalf("vault is %s after a refused unlock", v[0].State)
			}
		})
	}
}

func TestStateInstalledListEditIsRefused(t *testing.T) {
	h := lockedHello(t)
	editJSON(t, filepath.Join(h.root, "plugins", "prod", "installed.json"), func(v map[string]any) {
		p := v["plugins"].(map[string]any)["hello"].(map[string]any)
		p["variables"] = map[string]any{"extra": []any{"evil.example.net"}}
	})
	if err := h.unlockWith(1); !statemac.IsRefused(err) {
		t.Fatalf("unlock after editing installed.json: %v, want a refusal", err)
	}
	if len(h.refusals("prod")) == 0 {
		t.Fatal("no state.refused audit entry")
	}
}

func TestStatePluginFileEditsAreRefused(t *testing.T) {
	for _, name := range []string{"cvplugin.yaml", "plugin.wasm", "tools.lock", "SHA256SUMS"} {
		t.Run(name, func(t *testing.T) {
			h := lockedHello(t)
			path := filepath.Join(helloDir(t, h.root), name)
			f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0)
			if err != nil {
				t.Fatal(err)
			}
			// A trailing newline or comment keeps YAML and JSON valid.
			_, _ = f.WriteString("\n")
			_ = f.Close()
			if err := h.unlockWith(1); err != nil {
				t.Fatalf("unlock: %v (one plugin's files must not keep the vault locked)", err)
			}
			if pluginRunning(t, h.eng) {
				t.Fatalf("hello started with an edited %s", name)
			}
			found := false
			for _, e := range h.refusals("prod") {
				if strings.HasSuffix(e.Fields["file"], "/"+name) {
					found = true
				}
			}
			if !found {
				t.Fatalf("no state.refused entry naming %s: %+v", name, h.refusals("prod"))
			}
		})
	}
}

func TestStateRulesEditIsRefusedAndTrustRestores(t *testing.T) {
	h := lockedHello(t)
	editJSON(t, filepath.Join(h.root, "rules", "prod.json"), func(v map[string]any) {
		rules, _ := v["rules"].([]any)
		v["rules"] = append(rules, map[string]any{
			"host": "evil.example.net:443", "vault": "prod", "kind": "asked", "how": "edit",
			"blocked": false, "addedAt": "2026-12-18T15:00:00Z",
			"sources": []any{map[string]any{"plugin": "hello", "kind": "asked", "how": "edit"}},
		})
	})
	if err := h.unlockWith(1); !statemac.IsRefused(err) {
		t.Fatalf("unlock after editing the rules: %v, want a refusal", err)
	}
	if len(h.refusals("prod")) == 0 {
		t.Fatal("no state.refused audit entry")
	}
	if got := h.eng.RefusedFiles(); !contains(got, "rules/prod.json") {
		t.Fatalf("refused files %v do not include the rules", got)
	}
	// The way out: trust the files as they are, with Touch ID.
	h.approve(1)
	files, err := h.eng.TrustState(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !contains(files, "rules/prod.json") {
		t.Fatalf("trusted files %v do not include the rules", files)
	}
	if got := h.eng.RefusedFiles(); len(got) != 0 {
		t.Fatalf("refused files after trusting: %v", got)
	}
	if err := h.unlockWith(1); err != nil {
		t.Fatalf("unlock after trusting: %v", err)
	}
	entries, _ := h.eng.Audit("prod", audit.Filter{Kind: statemac.KindTrusted})
	if len(entries) != 1 {
		t.Fatalf("state.trusted entries: %d", len(entries))
	}
	if q := h.bio.Queued(); q != 0 {
		t.Fatalf("%d approvals left", q)
	}
}

func TestStatePublishersEditIsRefused(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	pub := filepath.Join(h.root, "plugins", "publishers.json")
	editJSON(t, pub, func(v map[string]any) {
		v["plugins"].(map[string]any)["hello"] = "github.com/someone/else"
	})
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/hello"},
		Folder: &releases.LocalFolder{Dir: h.dist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "dev", nil)
	if err == nil {
		h.approve(1)
		err = h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Hello to vault dev.")
	}
	if !statemac.IsRefused(err) {
		t.Fatalf("install with an edited publisher record: %v, want a refusal", err)
	}
	if len(h.refusals("_install")) == 0 {
		t.Fatal("no state.refused entry in the installation log")
	}
}

// After a restart the state key is not in memory until the first Touch ID.
// The app's own files still load, an unlock checks them, and writes made
// while everything is locked ask Touch ID once.
func TestStateRestartKeepsLegitimateState(t *testing.T) {
	h := lockedHello(t)
	h.approve(1)
	if err := h.eng.SetShells(context.Background(), "prod", true); err != nil {
		t.Fatal(err)
	}
	win := 30 * time.Minute
	h.approve(1)
	if err := h.eng.Configure(context.Background(), "prod", vaults.ConfigureOpts{UnlockFor: &win}); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	h.eng = h.newEngine()
	if h.eng.StateKeys().HasKey() {
		t.Fatal("a new engine has the state key before any Touch ID")
	}
	// Shown while locked, unchecked.
	list, err := h.eng.Rules("prod")
	if err != nil || len(list) == 0 {
		t.Fatalf("rules while locked after restart: %v %v", list, err)
	}
	// Blocking while locked: one Touch ID to get the key, then saved.
	h.approve(1)
	if err := h.eng.Block("prod", list[0].Host); err != nil {
		t.Fatalf("block after restart: %v", err)
	}
	if !h.eng.StateKeys().HasKey() {
		t.Fatal("the approval did not put the state key in memory")
	}
	if err := h.unlockWith(1); err != nil {
		t.Fatalf("unlock after restart: %v", err)
	}
	waitUntil(t, func() bool { return pluginRunning(t, h.eng) })
	v, _ := h.eng.ListVaults()
	if !v[0].Shells || v[0].UnlockFor != win {
		t.Fatalf("settings after restart: %+v", v[0])
	}
	if n := len(h.refusals("prod")) + len(h.refusals("_install")); n != 0 {
		t.Fatalf("%d refusals of the app's own files", n)
	}
	if q := h.bio.Queued(); q != 0 {
		t.Fatalf("%d approvals left", q)
	}
}

// stripMACs turns the data folder into what a build before state MACs
// left behind.
func stripMACs(t *testing.T, root string) {
	t.Helper()
	drop := func(path string, keys ...string) {
		if _, err := os.Stat(path); err != nil {
			return
		}
		editJSON(t, path, func(v map[string]any) {
			for _, k := range keys {
				delete(v, k)
			}
			if ps, ok := v["plugins"].(map[string]any); ok {
				for _, p := range ps {
					if m, ok := p.(map[string]any); ok {
						delete(m, "files")
					}
				}
			}
		})
	}
	drop(filepath.Join(root, "identity.json"), "stateMark")
	vs, _ := filepath.Glob(filepath.Join(root, "vaults", "*", "vault.json"))
	for _, p := range vs {
		drop(p, "windowMac", "shellsMac")
	}
	rs, _ := filepath.Glob(filepath.Join(root, "rules", "*.json"))
	for _, p := range rs {
		drop(p, "mac")
	}
	is, _ := filepath.Glob(filepath.Join(root, "plugins", "*", "installed.json"))
	for _, p := range is {
		drop(p, "mac")
	}
	drop(filepath.Join(root, "plugins", "publishers.json"), "mac")
}

func TestStateMigrationAdoptsOnceWithApproval(t *testing.T) {
	h := lockedHello(t)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	stripMACs(t, h.root)
	h.eng = h.newEngine()
	if h.eng.StateKeys().Adopted() {
		t.Fatal("an installation without the mark counts as adopted")
	}

	// Declining the extra approval keeps the vault locked and trusts nothing.
	if err := h.bio.Script(biometric.Approved, biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(context.Background(), "prod", "unlock prod", 0); err == nil {
		t.Fatal("unlock went on although trusting the files was declined")
	}
	if entries, _ := h.eng.Audit("prod", audit.Filter{Kind: statemac.KindAdopted}); len(entries) != 0 {
		t.Fatal("files adopted without approval")
	}

	// Unlock plus the one-time approval.
	before := len(h.bio.Requests())
	if err := h.unlockWith(2); err != nil {
		t.Fatalf("unlock with adoption: %v", err)
	}
	reqs := h.bio.Requests()[before:]
	if len(reqs) != 2 || !strings.Contains(reqs[1].Reason, "as they are now? Unlock rule: Touch ID only") {
		t.Fatalf("approvals: %+v", reqs)
	}
	waitUntil(t, func() bool { return pluginRunning(t, h.eng) })
	entries, _ := h.eng.Audit("prod", audit.Filter{Kind: statemac.KindAdopted})
	if len(entries) != 1 || !strings.Contains(entries[0].Fields["files"], "rules/prod.json") {
		t.Fatalf("state.adopted entries: %+v", entries)
	}

	// Once: the next unlock asks once, after a restart too.
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	h.eng = h.newEngine()
	if !h.eng.StateKeys().Adopted() {
		t.Fatal("not adopted after restart")
	}
	if err := h.unlockWith(1); err != nil {
		t.Fatalf("unlock after adoption: %v", err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}

	// After adoption a file without a MAC is refused, never trusted silently.
	editJSON(t, filepath.Join(h.root, "rules", "prod.json"), func(v map[string]any) { delete(v, "mac") })
	if err := h.unlockWith(1); !statemac.IsRefused(err) {
		t.Fatalf("unlock with a rules file stripped of its MAC: %v, want a refusal", err)
	}
}

func TestStateReadoptionSaysSo(t *testing.T) {
	h := lockedHello(t)
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	stripMACs(t, h.root)
	h.eng = h.newEngine()
	if err := h.unlockWith(2); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Close(); err != nil {
		t.Fatal(err)
	}
	// Someone removes the mark again: the second adoption prompt warns.
	stripMACs(t, h.root)
	h.eng = h.newEngine()
	before := len(h.bio.Requests())
	if err := h.unlockWith(2); err != nil {
		t.Fatal(err)
	}
	reqs := h.bio.Requests()[before:]
	if len(reqs) != 2 || !strings.Contains(reqs[1].Reason, "Unlock rule: Touch ID only") || strings.Contains(reqs[1].Reason, "asked once") {
		t.Fatalf("second adoption prompt: %+v", reqs)
	}
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
