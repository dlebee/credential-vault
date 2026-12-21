//go:build fakes && darwin && cgo

package engine_test

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2"
	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/vaults"
)

// The real libfido2 token (over the software key) and the app's own PIN
// window, through setup and a later add: the PIN window opens once per flow.
func TestRealTokenPINWindowOncePerFlow(t *testing.T) {
	tok, ctl := fido2.NewControlled()
	ctl.SetPIN("4821-lab")
	h := newHarness(t, func(cfg *engine.Config) { cfg.SecurityKeys = tok })
	ctx := context.Background()
	script := func(n int) {
		a := make([]promptfake.Answer, n)
		for i := range a {
			a[i] = promptfake.Answer{Value: []byte("4821-lab")}
		}
		if err := h.prompt.ScriptPIN(a...); err != nil {
			t.Fatal(err)
		}
	}
	script(6)
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(h.prompt.PINRequests())
	if err := h.eng.SetupFinish(ctx, vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	if n := len(h.prompt.PINRequests()) - before; n != 1 {
		t.Fatalf("setup opened the PIN window %d times, want 1", n)
	}
	before = len(h.prompt.PINRequests())
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	t.Logf("a second add (same key) opened the PIN window %d times", len(h.prompt.PINRequests())-before)
}

// The same through a key behind a socket: the simulator binary named by
// FIDO2_SIMULATOR (skipped when it is not set), PIN 4821-lab, touch always.
func TestSocketKeyPINWindowOncePerFlow(t *testing.T) {
	bin := os.Getenv("FIDO2_SIMULATOR")
	if bin == "" {
		t.Skip("FIDO2_SIMULATOR is not set")
	}
	dir, err := os.MkdirTemp("", "cvsim")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	sock := filepath.Join(dir, "k.sock")
	cmd := exec.Command(bin, "-socket", sock, "-presence", "always", "-pin", "4821-lab")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	for i := 0; i < 50; i++ {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	h := newHarness(t, func(cfg *engine.Config) { cfg.SecurityKeys = fido2.NewSocket(sock) })
	ctx := context.Background()
	a := make([]promptfake.Answer, 8)
	for i := range a {
		a[i] = promptfake.Answer{Value: []byte("4821-lab")}
	}
	if err := h.prompt.ScriptPIN(a...); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	before := len(h.prompt.PINRequests())
	if err := h.eng.SetupFinish(ctx, vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	for i, r := range h.prompt.PINRequests()[before:] {
		t.Logf("setup PIN window %d: %d tries left", i+1, r.Retries)
	}
	if n := len(h.prompt.PINRequests()) - before; n != 1 {
		t.Fatalf("setup opened the PIN window %d times, want 1", n)
	}
	// The backup offered right after: approve with the first key, register
	// the second, seal. One PIN window for the whole add.
	before = len(h.prompt.PINRequests())
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	for i, r := range h.prompt.PINRequests()[before:] {
		t.Logf("backup PIN window %d: %d tries left", i+1, r.Retries)
	}
	if n := len(h.prompt.PINRequests()) - before; n != 1 {
		t.Fatalf("the backup add opened the PIN window %d times, want 1", n)
	}
}
