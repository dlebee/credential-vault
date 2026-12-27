//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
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

// AuditTail gives the newest entries first, no more than asked.
func TestAuditTail(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	for _, kind := range []string{"test.one", "test.two", "test.three"} {
		if err := h.eng.AppendAudit("prod", kind); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := h.eng.AuditTail("prod", 2)
	if err != nil || len(rows) != 2 || rows[0].Kind != "test.three" || rows[1].Kind != "test.two" {
		t.Fatalf("tail: %+v %v", rows, err)
	}
	all, err := h.eng.AuditTail("prod", 2000)
	if err != nil || len(all) < 4 || all[0].Kind != "test.three" {
		t.Fatalf("tail of everything: %d entries, %v", len(all), err)
	}
}

// An app's unlock is told the moment it has become the vault's unlock,
// before the person is asked. A request that is turned away because
// another unlock is under way, or that finds the vault open, is never told
// so: it has no prompt of its own to put a notice beside.
func TestUnlockForAppSaysWhenItIsTaken(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	var order []string
	second := 0
	var secondErr error
	h.approve(1)
	err := h.eng.UnlockForApp(ctx, "prod", "unlock prod", 0, func() {
		order = append(order, "accepted")
		if n := len(h.bio.Requests()); n != 1+1 { // setup and create asked; this unlock has not yet
			order = append(order, "asked-before-accepted")
		}
		// Another app asks while this one is under way.
		secondErr = h.eng.UnlockForApp(ctx, "prod", "unlock prod", 0, func() { second++ }, nil)
	}, func() { order = append(order, "answered") })
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(order, " "); got != "accepted answered" {
		t.Fatalf("signals: %q, want accepted then answered", got)
	}
	if secondErr != engine.ErrUnlockInProgress || second != 0 {
		t.Fatalf("a request that was turned away: err %v, told it was taken %d times", secondErr, second)
	}
	// The vault is open now: nothing to take.
	open := 0
	if err := h.eng.UnlockForApp(ctx, "prod", "unlock prod", 0, func() { open++ }, nil); err != nil || open != 0 {
		t.Fatalf("unlock of an open vault: err %v, told it was taken %d times", err, open)
	}
}

// The installation's own activity log can be started over too. Every
// approval is written to that log, so while it is damaged the approval
// that sets it aside cannot be recorded in it: the approval still counts,
// a refusal still refuses.
func TestInstallationLogCanBeStartedOver(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	ctx := context.Background()
	if why := h.eng.LogDamage(""); why != "" {
		t.Fatalf("a sound log is damaged: %s", why)
	}
	if _, err := h.eng.RestartLog(ctx, ""); !errors.Is(err, audit.ErrNotDamaged) {
		t.Fatalf("restart of a sound log: %v", err)
	}
	dir := filepath.Join(h.root, "audit", "_install")
	if err := os.WriteFile(filepath.Join(dir, "head.json"), []byte(`{"broken":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.AppendAudit("_install", "test.probe"); err == nil {
		t.Fatal("the log still takes entries: nothing to check")
	}
	if why := h.eng.LogDamage(""); why == "" {
		t.Fatal("a damaged installation log is not reported")
	}
	if err := h.bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if _, err := h.eng.RestartLog(ctx, ""); err == nil {
		t.Fatal("the log was set aside after a refusal")
	}
	if why := h.eng.LogDamage(""); why == "" {
		t.Fatal("a refused request repaired the log")
	}
	h.approve(1)
	archive, err := h.eng.RestartLog(ctx, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := lastApproval(h); got != "Set aside Credential Vault's own activity log and start a new one? The old one was changed outside the app or is damaged." {
		t.Fatalf("approval says %q", got)
	}
	if !strings.HasPrefix(archive, dir) {
		t.Fatalf("old files in %q", archive)
	}
	if why := h.eng.LogDamage(""); why != "" {
		t.Fatalf("still damaged: %s", why)
	}
	// Approvals work again.
	h.approve(1)
	if err := h.eng.Approve(ctx, "", "Turn on installing plugins from a development folder"); err != nil {
		t.Fatalf("an approval after the new log: %v", err)
	}
	if _, err := h.eng.RestartLog(ctx, "nosuchvault"); err == nil {
		t.Fatal("a log was started for a vault that does not exist")
	}
}
