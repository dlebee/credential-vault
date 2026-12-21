//go:build fakes

package bridge_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

func identityExists(t *testing.T, root string) bool {
	t.Helper()
	_, err := os.Stat(filepath.Join(root, "identity.json"))
	return err == nil
}

// The first-run setup lists what this build has: Touch ID and the Mac
// password with this Mac's real availability. Methods without a port in
// this build (security key, passkey: not released yet) are not listed, not
// offered on the unlock settings, and can be neither set up nor added.
func TestSetupMethodsListsWhatExists(t *testing.T) {
	h := newHarness(t, noKeysOrPasskeys)
	got := h.call("m1", "setup.methods", "{}")
	if got["ok"] != true {
		t.Fatalf("setup.methods: %v", got)
	}
	res := got["result"].(map[string]any)
	if res["canFinish"] != true || res["pending"] != false {
		t.Fatalf("options: %v", res)
	}
	ms := res["methods"].([]any)
	if len(ms) != 2 {
		t.Fatalf("methods: %v", ms)
	}
	first := ms[0].(map[string]any)
	if first["kind"] != "touchid" || first["built"] != true || first["availability"] != "available" {
		t.Fatalf("touchid: %v", first)
	}
	pw := ms[1].(map[string]any)
	if pw["kind"] != "macpassword" || pw["built"] != true || pw["availability"] != "available" {
		t.Fatalf("macpassword: %v", pw)
	}
	if h.prompt.ShownCodes() != nil && len(h.prompt.ShownCodes()) != 0 {
		t.Fatal("listing methods showed a code")
	}
	if got := h.call("m2", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	for i, kind := range []string{"fido2", "passkey"} {
		if got := h.call(fmt.Sprintf("m3-%d", i), "setup.finish", `{"method":"`+kind+`"}`); got["ok"] != false {
			t.Fatalf("set up with hidden %s: %v", kind, got)
		}
	}
	h.approve(1)
	if got := h.call("m4", "setup.finish", `{"method":"touchid"}`); got["ok"] != true {
		t.Fatalf("setup.finish touchid: %v", got)
	}
	st := h.call("m5", "unlock.settings", "{}")["result"].(map[string]any)
	en := st["enrollable"].(map[string]any)
	for _, kind := range []string{"fido2", "passkey"} {
		if _, ok := en[kind]; ok {
			t.Fatalf("hidden %s offered: %v", kind, en)
		}
		if got := h.call("m6-"+kind, "unlock.add", `{"kind":"`+kind+`"}`); got["ok"] != false {
			t.Fatalf("added hidden %s: %v", kind, got)
		}
	}
}

// Recovery code first, then the method. Nothing is on disk until the
// method is enrolled; a refused method keeps the code waiting.
func TestSetupRecoveryThenMethod(t *testing.T) {
	h := newHarness(t, noKeysOrPasskeys)
	got := h.call("f0", "setup.finish", `{"method":"touchid"}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "Start setup again") {
		t.Fatalf("finish before recovery: %v", got)
	}

	got = h.call("r1", "setup.recovery", "{}")
	if got["ok"] != true || got["result"].(map[string]any)["pending"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	if len(h.prompt.ShownCodes()) != 1 {
		t.Fatal("the recovery code was not shown once")
	}
	if identityExists(t, h.root) {
		t.Fatal("identity.json written before a method was chosen")
	}
	if n := len(h.bio.Requests()); n != 0 {
		t.Fatalf("%d Touch ID prompts during the recovery step", n)
	}

	got = h.call("f1", "setup.finish", `{"method":"fido2"}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "isn't available yet") {
		t.Fatalf("finish with a method that is not built: %v", got)
	}
	// Touch ID gone (lid closed) at the method step, and no login password
	// for the other method: refused before any prompt, nothing written,
	// the code still waits.
	h.touch.Set(biometric.NotAvailable)
	h.enc.SimulateNoPassword(true)
	got = h.call("f2", "setup.finish", `{"method":"touchid"}`)
	if got["ok"] != false || got["error"] != bridge.NoTouchIDMessage {
		t.Fatalf("finish without Touch ID: %v", got)
	}
	if identityExists(t, h.root) || len(h.bio.Requests()) != 0 {
		t.Fatal("a refused method wrote or prompted")
	}
	if res := h.call("m2", "setup.methods", "{}")["result"].(map[string]any); res["pending"] != true || res["canFinish"] != false {
		t.Fatalf("after a refused method: %v", res)
	}

	h.touch.Set(biometric.Available)
	h.enc.SimulateNoPassword(false)
	h.approve(1)
	got = h.call("f3", "setup.finish", `{"method":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("finish with Touch ID: %v", got)
	}
	if !identityExists(t, h.root) {
		t.Fatal("no identity after finishing")
	}
	if len(h.prompt.ShownCodes()) != 1 {
		t.Fatal("finishing showed another code")
	}
	if got := h.call("l1", "vault.list", "{}"); got["result"].(map[string]any)["setup"] != true {
		t.Fatalf("vault.list after setup: %v", got)
	}
	if res := h.call("m3", "setup.methods", "{}")["result"].(map[string]any); res["pending"] != false {
		t.Fatalf("still pending after setup: %v", res)
	}
}

// A Mac with no usable Touch ID finishes setup with the Mac password.
func TestSetupWithMacPasswordWithoutTouchID(t *testing.T) {
	h := newHarness(t)
	h.touch.Set(biometric.NotAvailable)
	h.enc.SimulateNoBiometry(true)
	if res := h.call("m1", "setup.methods", "{}")["result"].(map[string]any); res["canFinish"] != true {
		t.Fatalf("options: %v", res)
	}
	if got := h.call("r1", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	// A cancelled password sheet is named as such, and nothing is written.
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	got := h.call("f1", "setup.finish", `{"method":"macpassword"}`)
	if got["ok"] != false || got["error"] != "The Mac password was not entered. Try again." {
		t.Fatalf("cancelled: %v", got)
	}
	if identityExists(t, h.root) {
		t.Fatal("identity written after a cancel")
	}
	h.approve(1)
	got = h.call("f2", "setup.finish", `{"method":"macpassword"}`)
	if got["ok"] != true || !identityExists(t, h.root) {
		t.Fatalf("finish with the Mac password: %v", got)
	}
}

// No login password: the Mac password is listed but not usable, and a
// finish with it says why without writing or prompting.
func TestSetupMacPasswordWithoutLoginPassword(t *testing.T) {
	h := newHarness(t)
	h.enc.SimulateNoPassword(true)
	res := h.call("m1", "setup.methods", "{}")["result"].(map[string]any)
	if pw := res["methods"].([]any)[1].(map[string]any); pw["availability"] != "not-available" || res["canFinish"] != true {
		t.Fatalf("options: %v", res)
	}
	if got := h.call("r1", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	got := h.call("f1", "setup.finish", `{"method":"macpassword"}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "no login password") {
		t.Fatalf("finish: %v", got)
	}
	if identityExists(t, h.root) || len(h.bio.Requests()) != 0 {
		t.Fatal("wrote or prompted")
	}
}

// A Mac with no usable Touch ID and no login password: setup does not
// show a code it could never use, and says why.
func TestSetupRecoveryRefusedWithoutAnyMethod(t *testing.T) {
	h := newHarness(t, noKeysOrPasskeys)
	h.touch.Set(biometric.NotAvailable)
	h.enc.SimulateNoPassword(true)
	if res := h.call("m1", "setup.methods", "{}")["result"].(map[string]any); res["canFinish"] != false {
		t.Fatalf("options: %v", res)
	}
	got := h.call("r1", "setup.recovery", "{}")
	if got["ok"] != false || got["error"] != bridge.NoTouchIDMessage {
		t.Fatalf("setup.recovery without Touch ID: %v", got)
	}
	got = h.call("s1", "setup.start", "{}")
	if got["ok"] != false || got["error"] != bridge.NoTouchIDMessage {
		t.Fatalf("setup.start without Touch ID: %v", got)
	}
	if len(h.prompt.ShownCodes()) != 0 || identityExists(t, h.root) || len(h.bio.Requests()) != 0 {
		t.Fatal("something was shown, written or prompted")
	}
}

// The code waits a limited time in memory; after that, setup starts over.
func TestSetupCodeExpires(t *testing.T) {
	h := newHarness(t)
	if got := h.call("r1", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	h.clock.Advance(16 * time.Minute)
	got := h.call("f1", "setup.finish", `{"method":"touchid"}`)
	if got["ok"] != false || !strings.Contains(got["error"].(string), "Start setup again") {
		t.Fatalf("finish after the wait: %v", got)
	}
	if identityExists(t, h.root) || len(h.bio.Requests()) != 0 {
		t.Fatal("an expired code wrote or prompted")
	}
}
