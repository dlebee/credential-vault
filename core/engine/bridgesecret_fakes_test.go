//go:build fakes

package engine_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// fakeBridge checks references as the 1Password bridge does and reads from
// memory.
type fakeBridge struct {
	*onepassword.Bridge
	mu    sync.Mutex
	on    bool
	value []byte
	err   error
	reads []secretbridge.Ref
}

func (f *fakeBridge) On() bool { return f.on }

func (f *fakeBridge) Read(_ context.Context, ref secretbridge.Ref) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads = append(f.reads, ref)
	return f.value, f.err
}

func TestSecretThroughBridge(t *testing.T) {
	const ref = "op://Employee/Linode prod/credential"
	br := &fakeBridge{Bridge: onepassword.New(func() onepassword.Settings { return onepassword.Settings{Account: "my-team.1password.com"} }), on: true}
	h := newHarness(t, func(c *engine.Config) { c.SecretBridge = br })
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	ask := func(typed string) string {
		t.Helper()
		_ = os.Remove(h.secretOut)
		if err := h.prompt.Script(promptfake.Answer{Value: []byte(typed)}); err != nil {
			t.Fatal(err)
		}
		view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
		out := string(view)
		if err != nil {
			out += err.Error()
		}
		for _, s := range []string{"Linode prod", "op://Employee", "FAKE-from-op"} {
			if strings.Contains(out, s) {
				t.Errorf("the plugin saw %q: %s", s, out)
			}
		}
		return out
	}
	delivered := func() string { b, _ := os.ReadFile(h.secretOut); return string(b) }

	// Approved: one approval that names the item, one read, to the daemon.
	br.value = []byte("FAKE-from-op")
	before := len(h.bio.Requests())
	h.approve(1)
	if out := ask(ref); !strings.Contains(out, "delivered") || delivered() != "FAKE-from-op" {
		t.Fatalf("view %s, daemon got %q", out, delivered())
	}
	if len(br.reads) != 1 || br.reads[0].Text != ref {
		t.Fatalf("reads %+v", br.reads)
	}
	if !bytes.Equal(br.value, make([]byte, len(br.value))) {
		t.Error("the value was not wiped")
	}
	if got := h.prompt.LastReturned(); !bytes.Equal(got, make([]byte, len(got))) {
		t.Error("the reference was not wiped")
	}
	asked := h.bio.Requests()[before:]
	if len(asked) != 1 {
		t.Fatalf("%d approvals, want 1", len(asked))
	}
	for _, s := range []string{"credential", "Linode prod", "1Password", "Employee", "ello", "in vault prod", "of my-team.1password.com"} {
		if !strings.Contains(asked[0].Reason, s) {
			t.Errorf("the approval does not name %q: %s", s, asked[0].Reason)
		}
	}
	reqs := h.prompt.Requests()
	if !strings.Contains(reqs[len(reqs)-1].Choose, "1Password") {
		t.Errorf("no button to choose: %+v", reqs[len(reqs)-1])
	}

	// A typed token needs no approval and no read.
	n := len(h.bio.Requests())
	if ask("typed-token"); delivered() != "typed-token" || len(h.bio.Requests()) != n || len(br.reads) != 1 {
		t.Fatalf("typed token: daemon got %q, %d reads", delivered(), len(br.reads))
	}

	// Refused, a bad reference, off: nothing is read and nothing delivered.
	nothing := func(what string) {
		t.Helper()
		if len(br.reads) != 1 || delivered() != "" {
			t.Fatalf("%s: %d reads, daemon got %q", what, len(br.reads), delivered())
		}
	}
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if out := ask(ref); !strings.Contains(out, "cancelled") {
		t.Errorf("refused: %s", out)
	}
	nothing("refused")
	n = len(h.bio.Requests())
	if out := ask("op://Employee/Linode prod/credential?attribute=otp"); !strings.Contains(out, "not a 1Password secret reference") {
		t.Errorf("bad reference: %s", out)
	}
	nothing("bad reference")
	br.on = false
	if out := ask(ref); !strings.Contains(out, "1Password is off") {
		t.Errorf("off: %s", out)
	}
	nothing("off")
	if len(h.bio.Requests()) != n {
		t.Error("asked for an approval it could not use")
	}
	reqs = h.prompt.Requests()
	if reqs[len(reqs)-1].Choose != "" {
		t.Error("a button while the integration is off")
	}
	br.on = true

	// What a failed read says is not passed on.
	br.err, br.value = errors.New("no item Linode prod"), nil
	h.approve(1)
	ask(ref)
	if len(br.reads) != 2 || delivered() != "" {
		t.Fatalf("failed read: %d reads, daemon got %q", len(br.reads), delivered())
	}

	// The log says where a secret came from and never which item.
	entries, err := h.eng.Audit("prod", audit.Filter{})
	if err != nil {
		t.Fatal(err)
	}
	from := map[string]string{}
	for _, e := range entries {
		if strings.HasPrefix(e.Kind, "askSecret.") && e.Fields["from"] != "" {
			from[e.Kind] = e.Fields["from"]
		}
		for k, v := range e.Fields {
			if strings.HasPrefix(e.Kind, "askSecret.") && strings.Contains(v, "Linode") {
				t.Errorf("%s names the item in %s", e.Kind, k)
			}
		}
	}
	for _, k := range []string{"askSecret.delivered", "askSecret.cancelled", "askSecret.failed"} {
		if from[k] != "1Password" {
			t.Errorf("no %s entry from 1Password: %v", k, from)
		}
	}

	// Locked while the approval is up: approved, but nothing is read.
	br.err, br.value = nil, []byte("FAKE-from-op")
	reads := len(br.reads)
	h.approve(1)
	if err := h.bio.SetOnPrompt(func(biometric.Request) { _ = h.eng.Lock("prod") }); err != nil {
		t.Fatal(err)
	}
	ask(ref)
	if len(br.reads) != reads || delivered() != "" {
		t.Fatalf("locked during the approval: %d reads, daemon got %q", len(br.reads)-reads, delivered())
	}
}
