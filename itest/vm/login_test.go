//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/toolcheck"
)

// A vault has one home: tools keep their state in their usual folders
// there (~/.azure for az), shared by every plugin and the shell. Removing a
// plugin signs it out through its daemon's uninstall call (the itest
// remove scenario checks that); it does not wipe the home, so other state
// such as az settings stays. az config stands in for that state.
func TestToolStateLivesInSharedHome(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vlogin"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "azure-cli")
	machine := h.Hyper.machine(vault)
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		return toolcheck.Run(ctx, machine, vault, append([]string{"az"}, args...))
	}
	if out, err := run("config", "set", "core.collect_telemetry=no"); err != nil {
		t.Fatalf("az config set: %v\n%s", err, out)
	}
	h.Approve(1)
	if err := h.Engine.Remove(context.Background(), vault, "azure-cli", "Remove Azure CLI from vault "+vault+"."); err != nil {
		t.Fatal(err)
	}
	h.InstallPlugin(vault, "azure-cli")
	machine = h.Hyper.machine(vault)
	out, err := run("config", "get", "core.collect_telemetry")
	if err != nil || !strings.Contains(out, "no") {
		t.Fatalf("az state in the shared home did not survive a plugin remove: %v\n%s", err, out)
	}
	h.Lock(vault)
	h.Destroy(vault)
}
