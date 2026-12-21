//go:build fakes

package bridge_test

import (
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

// The first-run setup lists the methods honestly: Touch ID with this
// Mac's real availability, the later methods as not built.
func TestSetupMethodsListsWhatExists(t *testing.T) {
	h := newHarness(t)
	got := h.call("m1", "setup.methods", "{}")
	if got["ok"] != true {
		t.Fatalf("setup.methods: %v", got)
	}
	res := got["result"].(map[string]any)
	if res["canFinish"] != true || res["pending"] != false {
		t.Fatalf("options: %v", res)
	}
	ms := res["methods"].([]any)
	if len(ms) != 4 {
		t.Fatalf("methods: %v", ms)
	}
	first := ms[0].(map[string]any)
	if first["kind"] != "touchid" || first["built"] != true || first["availability"] != "available" {
		t.Fatalf("touchid: %v", first)
	}
	for _, m := range ms[1:] {
		mm := m.(map[string]any)
		if mm["built"] != false || mm["availability"] != nil {
			t.Fatalf("a method that is not built looks usable: %v", mm)
		}
	}
	if h.prompt.ShownCodes() != nil && len(h.prompt.ShownCodes()) != 0 {
		t.Fatal("listing methods showed a code")
	}
}

// Recovery code first, then the method. Nothing is on disk until the
// method is enrolled; a refused method keeps the code waiting.
func TestSetupRecoveryThenMethod(t *testing.T) {
	h := newHarness(t)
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
	// Touch ID gone (lid closed) at the method step: refused before any
	// prompt, nothing written, the code still waits.
	h.touch.Set(biometric.NotAvailable)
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

// A Mac with no usable Touch ID: setup does not show a code it could never
// use, and says why.
func TestSetupRecoveryRefusedWithoutAnyMethod(t *testing.T) {
	h := newHarness(t)
	h.touch.Set(biometric.NotAvailable)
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
