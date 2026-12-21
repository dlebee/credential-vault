//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// choiceRig: Touch ID and key A in one slot (any one), a confirmation
// window, vault dev, key A as the primary method.
func choiceRig(t *testing.T) (*keyRig, *confirmLog, []byte) {
	t.Helper()
	k := newKeyRig(t)
	k.setupV2()
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.SetPrimary(ctxb, "Make key A the primary method", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	return k, conf, dev
}

// Only the primary method is asked: no menu, and Touch ID, though in the
// rule and working, is not prompted.
func TestPrimaryIsTheOnlyMethodAsked(t *testing.T) {
	k, conf, dev := choiceRig(t)
	if got := k.identity().Primary; got != "keyA" {
		t.Fatalf("primary %q", got)
	}
	if f := k.lastAudit(AuditPrimarySet); f["id"] != "keyA" {
		t.Fatalf("audit %v", f)
	}
	prompts, touches := k.touch.count(), k.a.Touches
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("unlock with the primary key")
	}
	if got := approve(t, k.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("approval with the primary key: %s", got)
	}
	if k.touch.count() != prompts {
		t.Fatal("Touch ID was asked although the key is the primary method")
	}
	if k.a.Touches-touches != 2 || len(conf.shown()) == 0 {
		t.Fatalf("key touches %d, confirmations %v", k.a.Touches-touches, conf.shown())
	}
}

// When the primary cannot answer, nothing else is tried on its own; the
// person picks the backup for that one request.
func TestPrimaryUnavailableNoAutomaticFallback(t *testing.T) {
	k, _, dev := choiceRig(t)
	k.a.Plugged, k.b.Plugged = false, false
	prompts := k.touch.count()
	if _, err := k.unlock("dev"); !errors.Is(err, ErrChosenMethod) || !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("unlock with the primary key gone: %v", err)
	}
	if got := approve(t, k.m, "dev", "Keep dev open"); got == biometric.Approved {
		t.Fatal("approved with the primary key gone")
	}
	if k.touch.count() != prompts {
		t.Fatal("Touch ID was tried in the primary's place")
	}
	// The backup, chosen by hand for one request.
	backup := WithMethod(ctxb, MethodTouchID)
	if b, err := k.m.Unlock(backup, "dev", "unlock dev", 0); err != nil || !bytes.Equal(b, dev) {
		t.Fatalf("unlock with Touch ID chosen: %v", err)
	}
	res, err := k.m.Approver().Approve(backup, biometric.Request{Vault: "dev", Reason: "Keep dev open"})
	if err != nil || res != biometric.Approved {
		t.Fatalf("approval with Touch ID chosen: %s, %v", res, err)
	}
	if f := k.lastAudit(AuditApproved); f["methods"] != MethodTouchID {
		t.Fatalf("audit %v", f)
	}
	// The primary is unchanged: the next request asks the key again.
	if k.identity().Primary != "keyA" {
		t.Fatal("choosing a backup changed the primary")
	}
}

// A chosen method must be in the rule; it is refused before any prompt.
func TestChosenMethodOutsideTheRule(t *testing.T) {
	k, conf, _ := choiceRig(t)
	k.enrol("keyB", k.b) // registered, not in the rule
	prompts, shown := k.touch.count(), len(conf.shown())
	for _, id := range []string{"keyB", "nope"} {
		if _, err := k.m.Unlock(WithMethod(ctxb, id), "dev", "unlock dev", 0); !errors.Is(err, ErrNotInRule) {
			t.Fatalf("%s: %v", id, err)
		}
		if _, err := k.m.Approver().Approve(WithMethod(ctxb, id), biometric.Request{Reason: "Pair Claude"}); !errors.Is(err, ErrNotInRule) {
			t.Fatalf("approve %s: %v", id, err)
		}
	}
	if k.touch.count() != prompts || len(conf.shown()) != shown {
		t.Fatal("a refused choice prompted")
	}
	if err := k.m.SetPrimary(ctxb, "x", "keyB"); !errors.Is(err, ErrNotInRule) {
		t.Fatalf("primary outside the rule: %v", err)
	}
}

// A choice never lowers K: with Touch ID and a key both required, choosing
// one still asks the other.
func TestChoiceKeepsTheThreshold(t *testing.T) {
	k, conf, dev := choiceRig(t)
	if err := k.m.SetUnlockRule(ctxb, "require both", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	prompts, touches := k.touch.count(), k.a.Touches
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("2 of 2 with the primary key")
	}
	if k.touch.count()-prompts != 1 || k.a.Touches-touches != 1 {
		t.Fatalf("Touch ID %d, key %d: both must be asked", k.touch.count()-prompts, k.a.Touches-touches)
	}
	if err := k.m.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	k.a.Plugged, k.b.Plugged = false, false
	if _, err := k.m.Unlock(WithMethod(ctxb, MethodTouchID), "dev", "unlock dev", 0); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("2 of 2 with Touch ID chosen and the key gone: %v", err)
	}
	_ = conf
}

// A cancel of the chosen method ends the request; nothing else is asked.
func TestChosenMethodCancelEndsTheRequest(t *testing.T) {
	k, conf, _ := choiceRig(t)
	conf.ok = false
	prompts, touches := k.touch.count(), k.a.Touches
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Cancelled {
		t.Fatalf("cancelled confirmation of the primary key: %s", got)
	}
	if k.touch.count() != prompts || k.a.Touches != touches {
		t.Fatal("another method was asked after the cancel")
	}
}

// The primary goes with its method: removing it from the rule, or a rule
// without it, clears it. Changing it needs an approval.
func TestPrimaryFollowsTheRule(t *testing.T) {
	k, _, _ := choiceRig(t)
	k.touch.set(false)
	k.a.Touch = false
	if err := k.m.SetPrimary(ctxb, "Make Touch ID the primary method", MethodTouchID); err == nil {
		t.Fatal("changed the primary without an approval")
	}
	if k.identity().Primary != "keyA" {
		t.Fatal("a refused change wrote the primary")
	}
	k.touch.set(true)
	k.a.Touch = true
	if err := k.m.RemoveFromRule(WithMethod(ctxb, MethodTouchID), "stop key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if got := k.identity().Primary; got != "" {
		t.Fatalf("primary %q after its method left the rule", got)
	}
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.SetPrimary(ctxb, "Make key A primary", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.SetUnlockRule(ctxb, "Touch ID only", 1, [][]string{{MethodTouchID}}); err != nil {
		t.Fatal(err)
	}
	if got := k.identity().Primary; got != "" {
		t.Fatalf("primary %q after a rule without it", got)
	}
	if err := k.m.SetPrimary(context.Background(), "Back to the rule's order", ""); err != nil {
		t.Fatalf("clearing the primary: %v", err)
	}
}

// Setup can start with a security key: it is enrolled like a later add and
// becomes the rule alone. With no key plugged in, setup writes nothing and
// the recovery code keeps waiting.
func TestSetupWithASecurityKey(t *testing.T) {
	k := newKeyRig(t)
	code := ""
	show := func(c string) error { code = c; return nil }
	check := func(string) error { return nil }
	if err := k.m.BeginSetup(ctxb, show, check); err != nil {
		t.Fatal(err)
	}
	k.a.Plugged, k.b.Plugged = false, false
	if err := k.m.FinishSetup(ctxb, MethodFIDO2); err == nil {
		t.Fatal("setup finished with no key plugged in")
	}
	if id, _ := loadIdentity(k.root); id != nil {
		t.Fatal("a failed setup wrote identity.json")
	}
	if !k.m.SetupPending() {
		t.Fatal("the recovery code stopped waiting")
	}
	k.a.Plugged = true
	prompts := k.touch.count()
	if err := k.m.FinishSetup(ctxb, MethodFIDO2); err != nil {
		t.Fatalf("setup with key A: %v", err)
	}
	id := k.identity()
	if got := id.Rule.methodIDs(); len(got) != 1 || len(got[0]) != 1 || got[0][0] != MethodFIDO2 {
		t.Fatalf("rule after setup: %v", got)
	}
	if k.touch.count() != prompts {
		t.Fatal("setup with a key asked Touch ID")
	}
	// Creating a vault is an approval: the key needs the app's
	// confirmation window, which shows the action first.
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.create("dev")
	if _, err := k.unlock("dev"); err != nil {
		t.Fatalf("unlock with the key: %v", err)
	}
	if len(conf.shown()) == 0 {
		t.Fatal("creating a vault with the key showed no confirmation")
	}
	if code == "" {
		t.Fatal("no recovery code was shown")
	}
}
