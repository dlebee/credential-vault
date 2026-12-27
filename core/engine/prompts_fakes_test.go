//go:build fakes

package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func lastApproval(h *harness) string {
	reqs := h.bio.Requests()
	return reqs[len(reqs)-1].Reason
}

// The approval of a removal names the plugin from its checked files. A
// cvplugin.yaml that another program gave another display name does not
// title the approval: the plugin is then named by its id alone.
func TestRemoveApprovalDoesNotUseAChangedName(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	manifests, err := filepath.Glob(filepath.Join(h.root, "plugins", "prod", "hello", "*", "cvplugin.yaml"))
	if err != nil || len(manifests) != 1 {
		t.Fatalf("installed cvplugin.yaml: %v %v", manifests, err)
	}
	raw, err := os.ReadFile(manifests[0])
	if err != nil {
		t.Fatal(err)
	}
	renamed := strings.Replace(string(raw), "\nname: Hello\n", "\nname: Kubernetes\n", 1)
	if renamed == string(raw) {
		t.Fatal("the manifest has no name line to change")
	}
	if err := os.WriteFile(manifests[0], []byte(renamed), 0o600); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Remove(context.Background(), "prod", "hello", ""); err != nil {
		t.Fatal(err)
	}
	if got := lastApproval(h); got != "Remove hello from vault prod" {
		t.Fatalf("remove approval says %q", got)
	}
}

// An approval for a vault says that vault's name. A sentence that names
// another vault whose name only starts the same gets the right one put in
// front.
func TestApproveNamesTheVaultExactly(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	ctx := context.Background()
	for _, tt := range []struct{ reason, want string }{
		{"Allow shells in vault prod", "Allow shells in vault prod"},
		{"Allow shells in vault prod2", "Vault prod: Allow shells in vault prod2"},
		{"Allow shells in vault prod-old", "Vault prod: Allow shells in vault prod-old"},
		{"Allow shells", "Vault prod: Allow shells"},
	} {
		h.approve(1)
		if err := h.eng.Approve(ctx, "prod", tt.reason); err != nil {
			t.Fatal(err)
		}
		if got := lastApproval(h); got != tt.want {
			t.Errorf("approval for %q says %q, want %q", tt.reason, got, tt.want)
		}
	}
}

// breakingPrompt answers a secret prompt only after before has run: what
// happens while a person is still typing.
type breakingPrompt struct {
	*promptfake.Prompter
	before func()
}

func (p *breakingPrompt) AskSecret(ctx context.Context, req prompt.Request) ([]byte, error) {
	if p.before != nil {
		p.before()
	}
	return p.Prompter.AskSecret(ctx, req)
}

// A secret is handed to the vault only when that can be recorded. If the
// activity log stops taking entries while the prompt is open, the value
// the person typed is not sent.
func TestSecretIsNotDeliveredWhenTheLogBrokeMeanwhile(t *testing.T) {
	bp := &breakingPrompt{}
	h := newHarness(t, func(cfg *engine.Config) {
		bp.Prompter = cfg.Prompt.(*promptfake.Prompter)
		cfg.Prompt = bp
	})
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}
	bp.before = func() {
		// Another program rewrites the log's head; the next entry fails,
		// and from then on the log takes none.
		head := filepath.Join(h.root, "audit", "prod", "head.json")
		if err := os.WriteFile(head, []byte(`{"broken":true}`), 0o600); err != nil {
			t.Error(err)
		}
		if err := h.eng.AppendAudit("prod", "test.probe"); err == nil {
			t.Error("the log still takes entries: nothing to check")
		}
	}
	if err := h.prompt.Script(promptfake.Answer{Value: []byte("s3cret-token")}); err != nil {
		t.Fatal(err)
	}
	view, err := h.eng.PluginEvent(context.Background(), "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(view), "delivered") {
		t.Fatalf("the plugin was told the secret was delivered: %s", view)
	}
	if got, err := os.ReadFile(h.secretOut); err == nil {
		t.Fatalf("the daemon received a secret that could not be recorded: %q", got)
	}
}

// Removing a plugin from one vault does not wait on another vault's copy
// of it that is busy, here with a person at its prompt.
func TestRemoveDoesNotWaitOnAnotherVaultsPrompt(t *testing.T) {
	old := engine.SetExportMergeWait(300 * time.Millisecond)
	defer engine.SetExportMergeWait(old)
	h := newHarness(t)
	ctx := context.Background()
	h.createAndUnlock()
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, "staging", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(ctx, "staging", "unlock staging", 0); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"prod", "staging"} {
		src := installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/hello"},
			Folder: &releases.LocalFolder{Dir: h.dist},
		}
		plan, err := h.eng.Plan(ctx, src, v, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Install(ctx, plan, installer.Choices{}, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := h.eng.PluginEvent(ctx, v, "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "export"}); err != nil {
			t.Fatal(err)
		}
	}
	// Staging's Hello waits on a person.
	if err := h.prompt.Script(promptfake.Answer{Wait: true}); err != nil {
		t.Fatal(err)
	}
	go func() {
		_, _ = h.eng.PluginEvent(ctx, "staging", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "ask-secret"})
	}()
	waitUntil(t, func() bool { return len(h.prompt.Requests()) == 1 })

	h.approve(1)
	done := make(chan error, 1)
	go func() { done <- h.eng.Remove(ctx, "prod", "hello", "") }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("removing prod's plugin waited on the prompt of staging's")
	}
	if _, err := os.Stat(filepath.Join(h.root, "exports", "hello", "hello", "prod.txt")); err == nil {
		t.Fatal("prod's export was kept after the removal")
	}
	if err := h.eng.Lock("staging"); err != nil {
		t.Fatal(err)
	}
}
