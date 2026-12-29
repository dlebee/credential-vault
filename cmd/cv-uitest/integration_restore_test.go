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
// Kubernetes picker still asks the cloud plugins through the supervisor, and
// the Kevaso cluster knows the sign-in of the vault.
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
	for end := time.Now().Add(30 * time.Second); len(h.Kevaso.Requests()) < 4; time.Sleep(50 * time.Millisecond) { // who it is, and three rights
		if _, err := h.Engine.PluginView(ctx, "prod", "kevaso"); err != nil {
			t.Fatal(err)
		}
		if time.Now().After(end) {
			t.Fatal("the restored vault did not reach its Kevaso cluster")
		}
	}
	for _, r := range h.Kevaso.Requests() {
		if !strings.HasPrefix(r.Path, "/auth/") {
			t.Fatalf("the restored sign-in was not taken: %s %s", r.Method, r.Path)
		}
	}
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
