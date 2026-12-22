//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"os"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if err := mustMakeImages(); err != nil {
		os.Stderr.WriteString(err.Error() + "\n")
		os.Exit(1)
	}
	os.Exit(m.Run())
}

func TestOfficialPlugins(t *testing.T) {
	buildOfficialPlugins(t)
	for _, id := range officialPlugins {
		id := id
		t.Run(id, func(t *testing.T) {
			h := NewHarness(t)
			vault := "v" + id
			if id == "azure-cli" {
				vault = "vazure"
			}
			if id == "github-cli" {
				vault = "vgithub"
			}
			if id == "digitalocean" {
				vault = "vdo"
			}
			h.CreateVault(vault)
			assertEmptyDisk(t, h.Root, vault)
			h.Unlock(vault, "unlock "+vault)
			if id == "kubernetes" {
				h.InstallPlugin(vault, id, "k9s") // so its check runs below
			} else {
				h.InstallPlugin(vault, id)
			}
			m := loadPluginManifest(t, id)
			checks := toolChecks(t, m)
			h.runChecks(vault, checks)
			h.Lock(vault)
			if got := h.vaultState(vault); got == "open" {
				t.Fatalf("vault %s still open after Lock", vault)
			}
			start := time.Now()
			h.Unlock(vault, "unlock "+vault+" again")
			if d := time.Since(start); d >= 30*time.Second {
				t.Fatalf("second unlock of %s took %s, want under 30s", vault, d)
			}
			h.runChecks(vault, checks)
			h.Lock(vault)
			h.Destroy(vault)
		})
	}
}
