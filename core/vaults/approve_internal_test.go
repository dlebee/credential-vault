//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// confirmLog records the approval confirmations shown and answers them.
type confirmLog struct {
	mu   sync.Mutex
	seen []string // vault|reason|method
	ok   bool
}

func (c *confirmLog) fn(_ context.Context, vault, reason, method string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, vault+"|"+reason+"|"+method)
	if !c.ok {
		return sealer.ErrNotApproved
	}
	return nil
}

func (c *confirmLog) shown() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.seen...)
}

func identityBytes(t *testing.T, root string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(root, "identity.json"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func approve(t *testing.T, m *Manager, vault, reason string) biometric.Result {
	t.Helper()
	res, err := m.Approver().Approve(context.Background(), biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		t.Fatalf("approve %q: %v", reason, err)
	}
	return res
}

// Before the move to the rule format, Touch ID approves as it always did.
// This is the only path that reaches the configured Touch ID approver.
func TestApproveBeforeTheRuleFormatUsesTouchID(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.m = r.open() // a newly started app: no state key in memory yet
	if got := approve(t, r.m, "", "Pair Claude"); got != biometric.Approved {
		t.Fatalf("legacy approval: %s", got)
	}
	if r.touch.count() != 0 {
		t.Fatal("the legacy approval asked the enclave instead of the Touch ID approver")
	}
}

// Once the state key is in memory, an installation in the format before
// rules is checked like any other: the approval opens the master key with
// the reason shown, and the key must be the one in use. The plain Touch ID
// approver (bioOK here, which says yes to anything) is not what answers.
func TestApproveBeforeTheRuleFormatIsCheckedOnceTheKeyIsInMemory(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	r.mustUnlock("dev")
	p := r.touch.count()
	if got := approve(t, r.m, "dev", "Pair Claude"); got != biometric.Approved {
		t.Fatalf("approval: %s", got)
	}
	if r.touch.count() != p+1 || r.touch.lastReason() != "Pair Claude" {
		t.Fatal("the approval did not open the master key with its reason")
	}
	r.touch.set(false)
	if got := approve(t, r.m, "dev", "Pair Claude"); got != biometric.Cancelled {
		t.Fatalf("declined approval: %s (the plain Touch ID approver answered?)", got)
	}
}

// Once the installation uses the rule, the configured Touch ID approver is
// never asked: it would approve anything here (bioOK), and the rule says no.
func TestApproveWithTheRuleNeverFallsBackToTouchIDApprover(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.touch.set(false)
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Cancelled {
		t.Fatalf("rule declined, got %s (the Touch ID approver was used?)", got)
	}
	// The vault manager's own approvals (keep open, destroy) take the same path.
	if err := r.m.approve(context.Background(), "dev", "Keep dev open"); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("manager approval with the rule declined: %v", err)
	}
	// And the state-key unlocker, used when the state key is not in memory.
	if err := r.m.unlockState(context.Background(), "Trust the files in dev"); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("state unlocker with the rule declined: %v", err)
	}
	r.touch.set(true)
	before := identityBytes(t, r.root)
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("rule met: %s", got)
	}
	if got := r.touch.lastReason(); got != "Allow api.example.com in dev" {
		t.Fatalf("Touch ID showed %q", got)
	}
	if !bytes.Equal(identityBytes(t, r.root), before) {
		t.Fatal("an approval changed identity.json")
	}
}

// Any one of Touch ID or a security key: the key can approve, but only
// after a native window has shown the exact action; cancelling it asks
// nothing of the key.
func TestApproveWithASecurityKeyConfirmsTheReasonFirst(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	// A Mac without Touch ID: the method cannot answer, so the key may.
	k.enc.unwrapErr = sealer.ErrNoBiometry
	touches := k.a.Touches
	if got := approve(t, k.m, "prod", "Install Kubernetes 0.3.0 in prod"); got != biometric.Approved {
		t.Fatalf("key approval: %s", got)
	}
	if f := k.lastAudit(AuditApproved); f["vault"] != "prod" || f["methods"] != "keyA" {
		t.Fatalf("approval audit %v", f)
	}
	want := "prod|Install Kubernetes 0.3.0 in prod|security key"
	if s := conf.shown(); len(s) != 1 || s[0] != want {
		t.Fatalf("confirmations %q, want [%q]", s, want)
	}
	if k.a.Touches-touches != 1 {
		t.Fatalf("key touched %d times", k.a.Touches-touches)
	}

	// Cancelled confirmation: not approved, and the key is never asked.
	conf.ok = false
	touches = k.a.Touches
	if got := approve(t, k.m, "prod", "Install Git 0.2.0 in prod"); got != biometric.Cancelled {
		t.Fatalf("cancelled confirmation: %s", got)
	}
	if k.a.Touches != touches {
		t.Fatal("the key was asked after the confirmation was cancelled")
	}

	// A declined touch is a cancel too.
	conf.ok = true
	k.a.Touch = false
	if got := approve(t, k.m, "prod", "Install Git 0.2.0 in prod"); got != biometric.Cancelled {
		t.Fatalf("declined touch: %s", got)
	}
	k.a.Touch = true

	// With no key plugged in, the key is skipped without a confirmation for
	// nothing. (Presence is per USB bus, not per key: with another key
	// plugged in, the confirmation shows and the key then fails closed.)
	k.a.Plugged, k.b.Plugged = false, false
	before := len(conf.shown())
	if got := approve(t, k.m, "prod", "Install Git 0.2.0 in prod"); got == biometric.Approved {
		t.Fatal("approved with Touch ID declined and the key unplugged")
	}
	if len(conf.shown()) != before {
		t.Fatal("confirmed for a key that is not plugged in")
	}
}

// Without a confirmation window, a method that cannot show the reason does
// not approve actions at all (it still unlocks).
func TestApproveWithoutAConfirmWindowRefusesBlindMethods(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.RemoveFromRule(ctxb, "key only", MethodTouchID); err != nil {
		t.Fatal(err)
	}
	touches := k.a.Touches
	if got := approve(t, k.m, "dev", "Open a shell in vault dev"); got != biometric.Unavailable {
		t.Fatalf("key-only rule without a confirm window: %s", got)
	}
	if k.a.Touches != touches {
		t.Fatal("the key was asked to approve an action it cannot show")
	}
	if err := k.m.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("the key no longer unlocks")
	}
}

// Touch ID and a key (2 of 2): both are needed. With the key unplugged the
// approval fails closed even though Touch ID said yes.
func TestApproveNeedsTheWholeRule(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.enrol("keyA", k.a)
	if err := k.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	k.a.Plugged, k.b.Plugged = false, false
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Unavailable {
		t.Fatalf("one of two: %s", got)
	}
	if len(conf.shown()) != 0 {
		t.Fatalf("confirmed with no key plugged in: %v", conf.shown())
	}
	// Another key plugged in, but not this one: still fails closed.
	k.b.Plugged = true
	if got := approve(t, k.m, "", "Pair Claude"); got == biometric.Approved {
		t.Fatal("approved with the wrong key plugged in")
	}
	k.b.Plugged = false
	k.a.Plugged = true
	shown := len(conf.shown())
	prompts := k.touch.count()
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Approved {
		t.Fatalf("both: %s", got)
	}
	if k.touch.count()-prompts != 1 || len(conf.shown())-shown != 1 {
		t.Fatalf("Touch ID prompts %d, confirmations %v", k.touch.count()-prompts, conf.shown())
	}
	if got := k.touch.lastReason(); got != "Pair Claude" {
		t.Fatalf("Touch ID showed %q", got)
	}
}

// A changed fingerprint retires the Touch ID key: approvals fail closed;
// the recovery code is not an approval method.
func TestApproveAfterTouchIDIsGone(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	id := r.identity()
	if err := r.enc.Delete(context.Background(), id.Methods[0].sealerRef()); err != nil {
		t.Fatal(err)
	}
	if got := approve(t, r.m, "", "Pair Claude"); got == biometric.Approved {
		t.Fatal("approved with the only method gone")
	}
}

// A withdrawn request is an error, not a result, and asks no one.
func TestApproveWithdrawnContext(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	prompts := r.touch.count()
	res, err := r.m.Approver().Approve(ctx, biometric.Request{Reason: "Pair Claude"})
	if err == nil || res == biometric.Approved {
		t.Fatalf("withdrawn: %s, %v", res, err)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("withdrawn: %v", err)
	}
	if r.touch.count() != prompts {
		t.Fatal("a withdrawn request prompted")
	}
}

// Requests the operating system would refuse to show are refused first.
func TestApproveValidatesTheRequest(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	prompts := r.touch.count()
	for _, reason := range []string{"", "two\nlines"} {
		if _, err := r.m.Approver().Approve(context.Background(), biometric.Request{Reason: reason}); err == nil {
			t.Fatalf("%q was shown", reason)
		}
	}
	if r.touch.count() != prompts {
		t.Fatal("an invalid request prompted")
	}
}

// A decline ends the whole approval: no later method is asked, even one
// that could answer, and the result is Cancelled.
func TestApproveStopsAtTheFirstDecline(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	// Touch ID first in the slot, declined: the key is never asked.
	k.touch.set(false)
	touches := k.a.Touches
	if got := approve(t, k.m, "prod", "Install Git 0.2.0 in prod"); got != biometric.Cancelled {
		t.Fatalf("declined Touch ID: %s", got)
	}
	if len(conf.shown()) != 0 || k.a.Touches != touches {
		t.Fatalf("a later method was asked after a decline: confirmations %v, touches %d", conf.shown(), k.a.Touches-touches)
	}
	for _, kind := range k.auditKinds() {
		if kind == AuditApproved {
			t.Fatal("a declined approval was audited as approved")
		}
	}
	k.touch.set(true)

	// The key first (its own slot), its confirmation cancelled: Touch ID in
	// the next slot is not asked.
	if err := k.m.SetUnlockRule(ctxb, "key or Touch ID", 1, [][]string{{"keyA"}, {MethodTouchID}}); err != nil {
		t.Fatal(err)
	}
	conf.ok = false
	prompts := k.touch.count()
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Cancelled {
		t.Fatalf("cancelled confirmation: %s", got)
	}
	if k.touch.count() != prompts {
		t.Fatal("Touch ID was asked after the confirmation was cancelled")
	}

	// Unlocking is unchanged: there a cancel moves on to the next option.
	conf.ok = true
	k.create("dev")
	k.touch.set(false)
	if _, err := k.unlock("dev"); err != nil {
		t.Fatalf("unlock with the key after a cancel: %v", err)
	}
}

// Touch ID that is not there (no sensor, lid closed, locked out)
// is skipped, so another method meets "any one"; it never lowers K.
func TestApproveWithoutTouchIDUsesTheOtherMethods(t *testing.T) {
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
	k.enc.unwrapErr = sealer.ErrNoBiometry
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Approved {
		t.Fatalf("1 of 2 without Touch ID: %s", got)
	}
	if err := k.m.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("unlock without Touch ID did not use the key")
	}

	// 2 of 2: the key alone never meets it, and once K cannot be reached
	// the key is not even asked.
	k.enc.unwrapErr = nil
	if err := k.m.SetUnlockRule(ctxb, "require both", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	k.enc.unwrapErr = sealer.ErrNoBiometry
	touches, shown := k.a.Touches, len(conf.shown())
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Unavailable {
		t.Fatalf("2 of 2 without Touch ID: %s", got)
	}
	if k.a.Touches != touches || len(conf.shown()) != shown {
		t.Fatal("the key was asked although the rule could no longer be met")
	}
	if _, err := k.unlock("dev"); !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrNoBiometry) {
		t.Fatalf("unlock 2 of 2 without Touch ID: %v", err)
	}
}

// An enclave fault is not "unavailable": it ends the request with an error
// and asks no one else.
func TestApproveStopsOnAnEnclaveError(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	k.enc.unwrapErr = sealer.ErrEnclave
	res, err := k.m.Approver().Approve(ctxb, biometric.Request{Reason: "Pair Claude"})
	if err == nil || res == biometric.Approved || !errors.Is(err, sealer.ErrEnclave) {
		t.Fatalf("enclave error: %s, %v", res, err)
	}
	if len(conf.shown()) != 0 {
		t.Fatal("the key was asked after an enclave error")
	}
}

// A rule or method list changed while an approval's prompt was open: the
// approval is refused, not granted under what was read before.
func TestApproveRefusedWhenTheRuleChangesDuringThePrompt(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	k.enc.unwrapErr = sealer.ErrNoBiometry
	changed := false
	k.m.confirm = func(ctx context.Context, vault, reason, method string) error {
		if !changed {
			changed = true
			k.enrol("keyB", k.b) // registers a method: the installation changes
		}
		return nil
	}
	if got := approve(t, k.m, "", "Pair Claude"); got != biometric.Unavailable {
		t.Fatalf("approval across a change: %s", got)
	}
	if !changed {
		t.Fatal("the change did not happen during the prompt")
	}
}

// Once the installation used the rule, a missing or earlier-format
// identity.json does not hand approvals to Touch ID alone. DestroyAll (a new
// setup may follow) resets that.
func TestApproveNoFallbackAfterTheRule(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	path := filepath.Join(r.root, "identity.json")
	saved, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := approve(t, r.m, "", "Pair Claude"); got != biometric.Unavailable {
		t.Fatalf("identity.json gone: %s (the Touch ID approver would say yes)", got)
	}
	// A fresh Manager on a rule installation latches at Open, too.
	if err := os.WriteFile(path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	r.m = r.open()
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if got := approve(t, r.m, "", "Pair Claude"); got != biometric.Unavailable {
		t.Fatalf("after reopen, identity.json gone: %s", got)
	}
	if err := os.WriteFile(path, saved, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := r.m.DestroyAll(ctxb, "Erase everything"); err != nil {
		t.Fatal(err)
	}
	if got := approve(t, r.m, "", "Pair Claude"); got != biometric.Approved {
		t.Fatalf("after DestroyAll (before a new setup): %s", got)
	}
}

// The vault manager's own approvals load the state key, so the change that
// follows is MACed without asking the rule a second time.
func TestManagerApprovalAsksTheRuleOnce(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	// An app restart: a new Manager on an adopted installation, the state
	// key not in memory.
	r.m = r.open()
	if r.m.keys.HasKey() || !r.m.keys.Adopted() {
		t.Fatalf("after reopen: key in memory %v, adopted %v", r.m.keys.HasKey(), r.m.keys.Adopted())
	}
	prompts := r.touch.count()
	d := 30 * time.Minute
	// Without the state key loaded by the approval, Configure would ask for
	// it while holding the Manager's lock, and wait on itself forever.
	within(t, "changing the unlock window", func() error {
		return r.m.Configure(ctxb, "dev", ConfigureOpts{UnlockFor: &d})
	})
	if n := r.touch.count() - prompts; n != 1 {
		t.Fatalf("changing the unlock window asked Touch ID %d times", n)
	}
	if !r.m.keys.HasKey() {
		t.Fatal("the approval did not put the state key in memory")
	}
	r.m = r.open()
	prompts = r.touch.count()
	within(t, "allowing shells", func() error { return r.m.SetShells(ctxb, "dev", true) })
	if n := r.touch.count() - prompts; n != 1 {
		t.Fatalf("allowing shells asked Touch ID %d times", n)
	}
}

// The actions that rebuild the master key themselves (a new
// recovery code, a rule change, a new vault) are approvals too: a method
// that cannot show the reason needs the confirmation, and a cancel stops.
func TestActionRoutesConfirmBeforeAKey(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	// Touch ID is not there, so only the key can approve.
	k.enc.unwrapErr = sealer.ErrNoBiometry
	if err := k.m.RemoveFromRule(ctxb, "key only", MethodTouchID); err == nil {
		t.Fatal("removed Touch ID with the key unconfirmed (no confirmation window)")
	}
	conf := &confirmLog{ok: true}
	k.m.confirm = conf.fn
	if err := k.m.RemoveFromRule(ctxb, "key only", MethodTouchID); err != nil {
		t.Fatal(err)
	}
	k.m.confirm = nil
	touches := k.a.Touches
	if err := k.m.NewRecoveryCode(ctxb, "Make a new recovery code", func(string) error { return nil }, func(string) error { return nil }); err == nil {
		t.Fatal("a new recovery code with a key that cannot show the reason")
	}
	if err := k.m.SetUnlockRule(ctxb, "Touch ID only", 1, [][]string{{MethodTouchID}}); err == nil {
		t.Fatal("a rule change with a key that cannot show the reason")
	}
	if _, err := k.m.Create(ctxb, "new", Options{}); err == nil {
		t.Fatal("a new vault with a key that cannot show the reason")
	}
	if k.a.Touches != touches {
		t.Fatal("the key was asked to approve without its confirmation")
	}
	k.m.confirm = conf.fn
	conf.ok = false
	if err := k.m.NewRecoveryCode(ctxb, "Make a new recovery code", func(string) error { return nil }, func(string) error { return nil }); err == nil {
		t.Fatal("a new recovery code after the confirmation was cancelled")
	}
	if k.a.Touches != touches {
		t.Fatal("the key was asked after the confirmation was cancelled")
	}
	conf.ok = true
	if err := k.m.SetUnlockRule(ctxb, "Touch ID only", 1, [][]string{{MethodTouchID}}); err != nil {
		t.Fatalf("rule change with the confirmation: %v", err)
	}
	if s := conf.shown(); s[len(s)-1] != "|Touch ID only|security key" {
		t.Fatalf("confirmation %q", s[len(s)-1])
	}
}

// within runs f and fails the test if it errs or does not return in time
// (a deadlock), instead of hanging the whole run.
func within(t *testing.T, what string, f func() error) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("%s: %v", what, err)
		}
	case <-time.After(10 * time.Second):
		t.Fatalf("%s did not return in 10 s: deadlock", what)
	}
}
