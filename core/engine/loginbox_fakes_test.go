//go:build fakes

package engine_test

import (
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// "Create one in a throwaway browser": askSecret with box opens the login
// box without a prompt and answers "opened"; the token made there reaches
// the daemon through the vault agent's one-use key, and the Mac only
// relays the sealed message.
func TestAskSecretViaLoginBox(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	click := func() string {
		t.Helper()
		view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret-box"})
		if err != nil {
			t.Fatal(err)
		}
		return string(view)
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		deadline := time.Now().Add(10 * time.Second)
		for !ok() {
			if time.Now().After(deadline) {
				t.Fatalf("timed out waiting for %s", what)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	auditHas := func(kind string) func() bool {
		return func() bool {
			entries, err := h.eng.Audit("prod", audit.Filter{})
			return err == nil && hasKind(entries, kind)
		}
	}

	// Not installed: nothing opens.
	if v := click(); !strings.Contains(v, "unavailable") {
		t.Fatalf("view %s", v)
	}
	if n := len(h.box.TokenRequests()); n != 0 {
		t.Fatalf("%d boxes opened", n)
	}

	// Installed: opened at once, no prompt, the token arrives.
	h.box.Avail = true
	h.box.Token = "box-made-token"
	prompts := len(h.prompt.Requests())
	if v := click(); !strings.Contains(v, "opened") || strings.Contains(v, "box-made-token") {
		t.Fatalf("view %s", v)
	}
	if len(h.prompt.Requests()) != prompts {
		t.Fatal("the secure prompt was shown")
	}
	waitFor("the token at the daemon", func() bool {
		got, _ := os.ReadFile(h.secretOut)
		return string(got) == "box-made-token"
	})
	reqs := h.box.TokenRequests()
	if len(reqs) != 1 || reqs[0].URL != "https://example.com/hello/tokens" || reqs[0].Label == "" || len(reqs[0].Key) != 44 {
		t.Fatalf("box request %+v", reqs)
	}
	waitFor("delivered audit", auditHas("askSecret.delivered.loginbox"))

	// A message that does not open is refused; nothing reaches the daemon.
	_ = os.Remove(h.secretOut)
	h.box.Tamper = true
	click()
	waitFor("the refusal", func() bool { r := h.box.Results(); return len(r) == 2 && r[1] != nil })
	waitFor("cancelled audit", auditHas("askSecret.cancelled.loginbox"))
	if _, err := os.Stat(h.secretOut); err == nil {
		t.Fatal("a tampered token reached the daemon")
	}

	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	if !hasKind(entries, "askSecret.opened.loginbox") {
		t.Error("missing audit kind askSecret.opened.loginbox")
	}
	for _, e := range entries {
		for _, f := range e.Fields {
			if strings.Contains(f, "box-made-token") {
				t.Fatal("the token reached the audit log")
			}
		}
	}
}

// The box's window and its bar name the plugin by its display name and its
// id, as the secure prompt does, so a plugin cannot open a sign-in page
// under another plugin's name.
func TestLoginBoxNamesThePluginWithItsID(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	dir := rewriteManifest(t, h.dist, func(s string) string {
		return strings.Replace(s, "\nname: Hello\n", "\nname: \"GitHub CLI\"\n", 1)
	})
	if err := h.installHello(dir); err != nil {
		t.Fatal(err)
	}
	h.box.Avail = true
	h.box.Token = "box-made-token"
	if _, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret-box"}); err != nil {
		t.Fatal(err)
	}
	reqs := h.box.TokenRequests()
	if len(reqs) != 1 || reqs[0].Title != "“GitHub CLI” (hello)" || reqs[0].Label != "GitHub CLI - hello" {
		t.Fatalf("box request %+v", reqs)
	}
	// The vault agent took the label: the token still reaches the daemon.
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if got, _ := os.ReadFile(h.secretOut); string(got) == "box-made-token" {
			return
		}
		if time.Now().After(end) {
			t.Fatal("the token did not reach the daemon")
		}
	}
}
