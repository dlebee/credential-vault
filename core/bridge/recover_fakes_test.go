//go:build fakes

package bridge_test

import (
	"github.com/dlebee/credential-vault/core/device"
	"os"
	"path/filepath"
	"strings"
	"testing"

	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// Recovery over the bridge: the person picks the new method, the words come
// from the native prompt, and a Mac without Touch ID gets back in with the
// Mac password. Every refusal is plain and changes nothing.
func TestRecoverToAnotherMethod(t *testing.T) {
	h := newHarness(t, noKeysOrPasskeys)
	identity := func() string {
		b, err := os.ReadFile(filepath.Join(h.root, "identity.json"))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	words := func(code string) {
		if err := h.prompt.ScriptRecovery(promptfake.Answer{Value: []byte(code)}); err != nil {
			t.Fatal(err)
		}
	}
	// Nothing to recover yet: refused before the words are asked.
	if got := h.call("r0", "vault.recover", `{"method":"touchid"}`); got["ok"] != false || !strings.Contains(got["error"].(string), "no installation") {
		t.Fatalf("no installation: %v", got)
	}
	if got := h.call("s1", "setup.recovery", "{}"); got["ok"] != true {
		t.Fatalf("setup.recovery: %v", got)
	}
	h.approve(1)
	if got := h.call("s2", "setup.finish", `{"method":"touchid"}`); got["ok"] != true {
		t.Fatalf("setup.finish: %v", got)
	}
	code := string(h.prompt.ShownCodes()[0])
	h.enc.SimulateEnrollmentChange()
	h.touch.Set(biometric.NotAvailable)
	before := identity()

	refused := func(id, args, want string) {
		t.Helper()
		got := h.call(id, "vault.recover", args)
		if got["ok"] != false || !strings.Contains(got["error"].(string), want) {
			t.Fatalf("%s: %v, want %q", args, got, want)
		}
		if identity() != before {
			t.Fatalf("%s changed identity.json", args)
		}
	}
	refused("r1", `{}`, "Choose an unlock method")
	refused("r2", `{"method":"nope"}`, "Choose an unlock method")
	refused("r3", `{"method":"fido2"}`, "available in this build")
	refused("r4", `{"method":"touchid"}`, "Touch ID isn't available on this Mac")
	refused("r5", `{"method":"macpassword"}`, "") // the words window was cancelled
	words("legal winner thank year wave sausage worth useful legal winner thank yellow")
	refused("r6", `{"method":"macpassword"}`, "does not match "+device.This)
	words("legal legal legal legal legal legal legal legal legal legal legal legal")
	refused("r7", `{"method":"macpassword"}`, "valid recovery words")
	words(code) // no approval scripted: the password sheet is cancelled
	refused("r8", `{"method":"macpassword"}`, "Mac password was not entered")

	words(code)
	h.approve(1)
	if got := h.call("r9", "vault.recover", `{"method":"macpassword"}`); got["ok"] != true {
		t.Fatalf("recover: %v", got)
	}
	st := h.call("u1", "unlock.settings", "{}")["result"].(map[string]any)
	ms := st["methods"].([]any)
	if len(ms) != 1 || ms[0].(map[string]any)["kind"] != "macpassword" {
		t.Fatalf("methods after recovery: %v", ms)
	}
}
