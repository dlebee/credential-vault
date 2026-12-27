//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/toolcheck"
)

// Tools installed in a vault are read again at every unlock and found to
// be the ones installed: nothing is installed a second time, also after a
// tool has run and left its own files beside them, and the unlock stays
// quick.
func TestRelockFindsInstalledToolsUnchanged(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vrelock"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "azure-cli")
	h.InstallPlugin(vault, "kubernetes")
	az := func() {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		if out, err := toolcheck.Run(ctx, h.Hyper.machine(vault), vault, []string{"az", "version"}); err != nil {
			t.Fatalf("az version: %v\n%s", err, out)
		}
	}
	az()
	record := filepath.Join(h.Root, "vaults", vault, "installed.json")
	first, err := os.ReadFile(record)
	if err != nil || len(first) < 10 {
		t.Fatalf("no record of what was installed: %v %q", err, first)
	}
	for i := 1; i <= 2; i++ {
		h.Lock(vault)
		start := time.Now()
		h.Unlock(vault, "unlock "+vault)
		took := time.Since(start)
		t.Logf("unlock %d with azure-cli and kubernetes installed: %s", i, took.Round(10*time.Millisecond))
		if took > 30*time.Second {
			t.Fatalf("unlock %d took %s: the tools were installed again", i, took)
		}
		now, err := os.ReadFile(record)
		if err != nil || string(now) != string(first) {
			t.Fatalf("unlock %d changed the record of what is installed (%v)", i, err)
		}
		az()
	}
	h.Lock(vault)
	h.Destroy(vault)
}
