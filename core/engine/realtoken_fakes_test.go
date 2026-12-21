//go:build fakes && darwin && cgo

package engine_test

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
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
	// The same key again is refused: it is already added.
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err == nil || !strings.Contains(err.Error(), "already added") {
		t.Fatalf("the same key as a second add: %v", err)
	}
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
}

// startBench runs the simulator binary with two keys in a folder (A: PIN 1234
// plugged in, B: PIN 5678 unplugged) and returns the folder and a plug function
// that drives its control page.
func startBench(t *testing.T) (dir string, plug func(id string, on bool)) {
	t.Helper()
	bin := os.Getenv("FIDO2_SIMULATOR")
	if bin == "" {
		t.Skip("FIDO2_SIMULATOR is not set")
	}
	d, err := os.MkdirTemp("", "cvb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	cmd := exec.Command(bin, "-dir", d, "-presence", "always", "-ui", "127.0.0.1:0")
	out, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	urlc := make(chan string, 1)
	go func() {
		buf := make([]byte, 4096)
		var all string
		for {
			n, err := out.Read(buf)
			all += string(buf[:n])
			if i := strings.Index(all, "control page "); i >= 0 {
				rest := all[i+len("control page "):]
				if j := strings.IndexByte(rest, '\n'); j >= 0 {
					urlc <- rest[:j]
					return
				}
			}
			if err != nil {
				return
			}
		}
	}()
	var base string
	select {
	case base = <-urlc:
	case <-time.After(10 * time.Second):
		t.Fatal("the simulator did not start")
	}
	plug = func(id string, on bool) {
		t.Helper()
		body := fmt.Sprintf(`{"id":%q,"on":%v}`, id, on)
		res, err := http.Post(base+"api/plug", "application/json", strings.NewReader(body))
		if err != nil || res.StatusCode != 200 {
			t.Fatalf("plug %s %v: %v", id, on, err)
		}
		res.Body.Close()
	}
	return d, plug
}

// The whole path against two simulated keys, headless: the first key at setup,
// the same key refused as a backup, the second key added, each key unlocking a
// vault alone, and one key removed.
func TestTwoKeysFullPath(t *testing.T) {
	dir, plug := startBench(t)
	h := newHarness(t, func(cfg *engine.Config) { cfg.SecurityKeys = fido2.NewSocketDir(dir) })
	ctx := context.Background()
	pins := func(p ...string) {
		t.Helper()
		a := make([]promptfake.Answer, len(p))
		for i := range p {
			a[i] = promptfake.Answer{Value: []byte(p[i])}
		}
		if err := h.prompt.ScriptPIN(a...); err != nil {
			t.Fatal(err)
		}
	}
	windows := func() int { return len(h.prompt.PINRequests()) }
	keyMethods := func() []engine.UnlockMethod {
		st, err := h.eng.UnlockSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []engine.UnlockMethod
		for _, m := range st.Methods {
			if m.Kind == vaults.MethodFIDO2 {
				out = append(out, m)
			}
		}
		return out
	}

	// 1. The first key (A) at setup: one PIN window.
	pins("1234")
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(ctx, vaults.MethodFIDO2); err != nil {
		t.Fatalf("setup with key A: %v", err)
	}
	if n := windows(); n != 1 {
		t.Fatalf("setup opened %d PIN windows, want 1", n)
	}

	// 2. The same key as a backup is refused, nothing is stored.
	pins("1234")
	err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, "")
	if err == nil || !strings.Contains(err.Error(), "already added") {
		t.Fatalf("the same key as a backup: %v", err)
	}
	if len(keyMethods()) != 1 {
		t.Fatal("a duplicate was stored")
	}

	// 3. Plug B in as well (A approves, B registers, each with its own PIN).
	plug("b", true)
	before := windows()
	pins("1234", "5678", "5678", "5678")
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("backup key B: %v", err)
	}
	if n := windows() - before; n != 2 {
		t.Fatalf("the backup add opened %d PIN windows, want 2 (A to approve, B to register and seal)", n)
	}
	ms := keyMethods()
	if len(ms) != 2 {
		t.Fatalf("%d keys after the backup", len(ms))
	}
	// With both keys plugged in, each PIN window names its key.
	rs := h.prompt.PINRequests()[before:]
	if !strings.Contains(rs[0].Reason, "“Security key”") || !strings.Contains(rs[1].Reason, "“Security key 2”") {
		t.Fatalf("PIN windows do not name their keys: %q / %q", rs[0].Reason, rs[1].Reason)
	}

	// 4a. Both keys plugged in: the first one in the rule answers, and the PIN
	// window is for that key.
	pins("1234", "1234", "1234", "1234")
	if _, err := h.eng.CreateVault(ctx, "both", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create a vault with both keys plugged in: %v", err)
	}
	if err := h.eng.Lock("both"); err != nil {
		t.Fatal(err)
	}

	// 4. A vault opens with A alone, then with B alone.
	plug("b", false)
	pins("1234", "1234", "1234", "1234")
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create a vault with key A: %v", err)
	}
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock with key A: %v", err)
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	plug("a", false)
	plug("b", true)
	pins("5678", "5678", "5678", "5678")
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock with key B alone: %v", err)
	}

	// 5. Remove one key (B approves); the other still opens.
	pins("5678", "5678")
	if err := h.eng.RemoveUnlockMethod(ctx, ms[1].ID); err != nil {
		t.Fatalf("remove key B: %v", err)
	}
	if len(keyMethods()) != 1 {
		t.Fatalf("%d keys after removing one", len(keyMethods()))
	}
	if err := h.eng.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	plug("b", false)
	plug("a", true)
	pins("1234", "1234")
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock with key A after removing B: %v", err)
	}
}
