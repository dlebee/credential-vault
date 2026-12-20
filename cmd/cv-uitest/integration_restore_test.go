//go:build fakes

package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// After a snapshot restore (what every Playwright test starts from), the
// Kubernetes picker still asks the cloud plugins through the supervisor.
func TestRestoredPickerAsksProviders(t *testing.T) {
	ui := uiDir(t)
	snap, err := os.MkdirTemp("/tmp", "cvus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(snap) })
	if err := seedSnapshot("all-plugins", "", snap); err != nil {
		t.Fatal(err)
	}
	h, err := startHarnessFrom(ui, "all-plugins", "", snap)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	ctx := context.Background()
	if _, err := h.Engine.PluginEvent(ctx, "prod", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "add-clusters"}); err != nil {
		t.Fatal(err)
	}
	var view string
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		v, err := h.Engine.PluginView(ctx, "prod", "kubernetes")
		if err != nil {
			t.Fatal(err)
		}
		view = string(v)
		if strings.Contains(view, "from-azure-cli") {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("restored picker never listed Azure CLI:\n%s", view)
}
