//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// In a real vault, Kubernetes asks Azure CLI for clusters through the
// supervisor: the picker lists Azure CLI as a source (signed out here) and
// the vault's audit log records the relayed call.
func TestIntegrationRelayInVault(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vint"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "azure-cli")
	h.InstallPlugin(vault, "kubernetes")
	ctx := context.Background()
	if _, err := h.Engine.PluginEvent(ctx, vault, "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"}); err != nil {
		t.Fatal(err)
	}
	var view string
	deadline := time.Now().Add(3 * time.Minute)
	for {
		raw, err := h.Engine.PluginView(ctx, vault, "kubernetes")
		view = string(raw)
		if err == nil && strings.Contains(view, "from-azure-cli") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("Azure CLI never answered as a source:\n%s", view)
		}
		time.Sleep(2 * time.Second)
	}
	if !strings.Contains(view, "Azure CLI is not signed in") {
		t.Fatalf("signed-out Azure source not shown:\n%s", view)
	}
	t.Logf("picker: %s", trimLog(view))
	// The relayed call is audited; the note arrives asynchronously.
	audited := false
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !audited; {
		entries, err := h.Engine.Audit(vault, audit.Filter{})
		if err != nil {
			t.Fatalf("audit: %v", err)
		}
		for _, e := range entries {
			if e.Kind == "integration.call" && e.Plugin == "kubernetes" && e.Fields["to"] == "azure-cli" && e.Fields["call"] == "cv/kubernetes/v1/cluster-list" {
				audited = true
			}
		}
		if !audited {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !audited {
		t.Fatalf("no integration.call audit entry")
	}
	h.Lock(vault)
	h.Destroy(vault)
}
