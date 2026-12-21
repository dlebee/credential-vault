//go:build fakes

package vaults

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// pwRig is the rule rig with a Manager whose sealer also makes Mac password
// keys. In the fake, both kinds of key are approved by r.touch, so the
// tests tell them apart by what only one kind survives: no Touch ID on
// this Mac, or a fingerprint change.
func newPwRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t)
	r.m = r.openPw()
	return r
}

func (r *rig) openPw() *Manager {
	r.t.Helper()
	m, err := Open(Config{Root: r.root, Sealer: r.enc, Approver: bioOK{}, MacPassword: r.enc})
	if err != nil {
		r.t.Fatal(err)
	}
	m.testMethods = map[string]Method{"testkey": r.keys}
	return m
}

func (r *rig) beginSetup() {
	r.t.Helper()
	if err := r.m.BeginSetup(ctxb, func(c string) error { r.code = c; return nil }, func(string) error { return nil }); err != nil {
		r.t.Fatal(err)
	}
}

func TestMacPasswordPromptKeepsFallbackAndShowsReason(t *testing.T) {
	p := macPassword{}.Prompt()
	if !p.PasswordFallback || !p.ShowsReason {
		t.Fatalf("%+v", p)
	}
	// Negative control: Touch ID hides the password button.
	if (touchID{}).Prompt().PasswordFallback {
		t.Fatal("touch id offers the password")
	}
	if (macPassword{}).Kind() != MethodMacPassword || MethodMacPassword != "macpassword" {
		t.Fatal("kind")
	}
}

// A Mac without Touch ID finishes setup with the Mac password, and the
// vaults it creates open with it.
func TestSetupWithMacPasswordWithoutTouchID(t *testing.T) {
	r := newPwRig(t)
	r.enc.SimulateNoBiometry(true)
	r.beginSetup()
	// Negative control: Touch ID cannot finish on this Mac.
	if err := r.m.FinishSetup(ctxb, MethodTouchID); !errors.Is(err, sealer.ErrNoBiometry) {
		t.Fatalf("touch id: %v", err)
	}
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	if r.touch.lastReason() != SetupFinishReason {
		t.Fatalf("setup sheet reason %q", r.touch.lastReason())
	}
	id := r.identity()
	if len(id.Methods) != 1 || id.Methods[0].ID != MethodMacPassword || id.Methods[0].Kind != MethodMacPassword {
		t.Fatalf("methods %+v", id.Methods)
	}
	if got := id.Rule.methodIDs(); id.Rule.K != 1 || len(got) != 1 || len(got[0]) != 1 || got[0][0] != MethodMacPassword {
		t.Fatalf("rule k=%d %v", id.Rule.K, got)
	}
	if r.enc.Keys() != 1 {
		t.Fatalf("keys %d", r.enc.Keys())
	}
	r.create("dev")
	before := r.touch.count()
	k1 := r.mustUnlock("dev")
	if r.touch.count() != before+1 || r.touch.lastReason() != "unlock dev" {
		t.Fatalf("prompts %d reason %q", r.touch.count()-before, r.touch.lastReason())
	}
	// A fingerprint change does not touch a password key.
	r.enc.SimulateEnrollmentChange()
	if k2 := r.mustUnlock("dev"); !bytes.Equal(k1, k2) {
		t.Fatal("disk key changed")
	}
	// A declined password sheet opens nothing.
	r.touch.set(false)
	if _, err := r.unlock("dev"); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("declined: %v", err)
	}
}

// Negative control for the fingerprint check above: a Touch ID setup on the
// same rig does break after a fingerprint change.
func TestTouchIDSetupBreaksOnFingerprintChangeButPasswordDoesNot(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	r.create("dev")
	r.mustUnlock("dev")
	r.enc.SimulateEnrollmentChange()
	if _, err := r.unlock("dev"); err == nil {
		t.Fatal("touch id key still opened after a fingerprint change")
	}
}

func TestSetupWithMacPasswordCancelledWritesNothing(t *testing.T) {
	r := newPwRig(t)
	r.beginSetup()
	r.touch.set(false)
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("cancelled: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.root, "identity.json")); !os.IsNotExist(err) {
		t.Fatalf("identity.json written: %v", err)
	}
	if r.enc.Keys() != 0 || !r.m.SetupPending() {
		t.Fatalf("keys %d pending %v", r.enc.Keys(), r.m.SetupPending())
	}
	r.touch.set(true)
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	if r.enc.Keys() != 1 {
		t.Fatalf("keys %d", r.enc.Keys())
	}
}

func TestSetupWithMacPasswordRefusedWithoutLoginPassword(t *testing.T) {
	r := newPwRig(t)
	r.enc.SimulateNoPassword(true)
	if why := r.m.EnrollableKinds(ctxb)[MethodMacPassword]; why == "" {
		t.Fatal("offered without a login password")
	}
	r.beginSetup()
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); !errors.Is(err, sealer.ErrNoPassword) {
		t.Fatalf("no password: %v", err)
	}
	if r.enc.Keys() != 0 || r.touch.count() != 0 || !r.m.SetupPending() {
		t.Fatalf("keys %d prompts %d pending %v", r.enc.Keys(), r.touch.count(), r.m.SetupPending())
	}
	// Touch ID still works for the same code.
	if err := r.m.FinishSetup(ctxb, MethodTouchID); err != nil {
		t.Fatal(err)
	}
}

// Negative control: a build without the Mac password neither offers nor
// accepts it.
func TestMacPasswordAbsentWithoutConfig(t *testing.T) {
	r := newRig(t)
	if _, ok := r.m.EnrollableKinds(ctxb)[MethodMacPassword]; ok {
		t.Fatal("offered without config")
	}
	r.beginSetup()
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); !errors.Is(err, ErrMethodNotAvailable) {
		t.Fatalf("finish: %v", err)
	}
	r.setupV2()
	if err := r.m.EnrollMethod(ctxb, MethodMacPassword, MethodMacPassword, "x"); err == nil {
		t.Fatal("enrolled without config")
	}
}

// Added from the unlock settings, the Mac password opens the vaults when
// Touch ID cannot; stopped, it no longer does.
func TestMacPasswordAddedStoppedAndUsedAgain(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	if why, ok := r.m.EnrollableKinds(ctxb)[MethodMacPassword]; !ok || why != "" {
		t.Fatalf("enrollable %q %v", why, ok)
	}
	keys := r.enc.Keys()
	if err := r.m.EnrollMethod(ctxb, MethodMacPassword, MethodMacPassword, "Credential Vault"); err != nil {
		t.Fatal(err)
	}
	if r.enc.Keys() != keys+1 {
		t.Fatal("no password key made")
	}
	// Registered but not in the rule: it opens nothing yet.
	r.enc.SimulateNoBiometry(true)
	if _, err := r.unlock("dev"); err == nil {
		t.Fatal("a registered method outside the rule opened a vault")
	}
	r.enc.SimulateNoBiometry(false)
	if err := r.m.AddToRule(ctxb, "Add the Mac password", MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	if r.lastAudit(AuditMethodAdded)["kind"] != MethodMacPassword {
		t.Fatalf("audit %v", r.lastAudit(AuditMethodAdded))
	}
	r.enc.SimulateNoBiometry(true)
	if got := r.mustUnlock("dev"); !bytes.Equal(got, dev) {
		t.Fatal("disk key changed")
	}
	r.enc.SimulateNoBiometry(false)
	if err := r.m.RemoveFromRule(ctxb, "Stop the Mac password", MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateNoBiometry(true)
	if _, err := r.unlock("dev"); err == nil {
		t.Fatal("a stopped Mac password still opened the vault")
	}
	r.enc.SimulateNoBiometry(false)
	if err := r.m.AddToRule(ctxb, "Use the Mac password again", MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateNoBiometry(true)
	r.mustUnlock("dev")
	// It survives an app restart.
	r.m = r.openPw()
	r.mustUnlock("dev")
}

// Approvals go through the rule. The password sheet shows the reason itself,
// so no confirmation window is needed (none is configured here).
func TestMacPasswordApprovesWithoutConfirmation(t *testing.T) {
	r := newPwRig(t)
	r.enc.SimulateNoBiometry(true)
	r.beginSetup()
	if err := r.m.FinishSetup(ctxb, MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	const reason = "Allow kubectl in dev"
	res, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: reason})
	if err != nil || res != biometric.Approved {
		t.Fatalf("approve: %v %v", res, err)
	}
	if r.touch.lastReason() != reason {
		t.Fatalf("sheet showed %q", r.touch.lastReason())
	}
	if r.lastAudit(AuditApproved)["methods"] != MethodMacPassword {
		t.Fatalf("audit %v", r.lastAudit(AuditApproved))
	}
	// Negative control: a declined sheet is not an approval.
	r.touch.set(false)
	if res, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: reason}); err != nil || res != biometric.Cancelled {
		t.Fatalf("declined: %v %v", res, err)
	}
}

func TestMacPasswordUsableAndForget(t *testing.T) {
	r := newPwRig(t)
	p := macPassword{s: r.enc, keys: r.enc}
	rec, err := p.Enroll(ctxb, "pw", "label")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Key.Label != SealerLabel || rec.Kind != MethodMacPassword || rec.ID != "pw" {
		t.Fatalf("%+v", rec)
	}
	if !p.Usable(ctxb, rec) {
		t.Fatal("new key not usable")
	}
	if err := p.Forget(ctxb, rec); err != nil {
		t.Fatal(err)
	}
	if p.Usable(ctxb, rec) {
		t.Fatal("deleted key still usable")
	}
	// Forgetting again, or a record with no key, is not an error.
	if err := p.Forget(ctxb, rec); err != nil {
		t.Fatal(err)
	}
	if err := p.Forget(ctxb, MethodRecord{ID: "x"}); err != nil {
		t.Fatal(err)
	}
	// Enrolling with no id is refused before a key is made.
	n := r.enc.Keys()
	if _, err := p.Enroll(ctxb, "", "label"); err == nil || r.enc.Keys() != n {
		t.Fatalf("empty id: %v keys %d", err, r.enc.Keys())
	}
	// Without the PasswordKeys part it is not available.
	if err := (macPassword{s: r.enc}).Available(ctxb); err == nil {
		t.Fatal("available without password keys")
	}
}

// The Mac password as the primary method: it alone is asked, and with
// Touch ID gone the vaults still open and actions are approved. Touch ID,
// chosen by hand, is the backup.
func TestMacPasswordAsPrimary(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	if err := r.m.EnrollMethod(ctxb, MethodMacPassword, MethodMacPassword, ""); err != nil {
		t.Fatal(err)
	}
	if err := r.m.AddToRule(ctxb, "Add the Mac password", MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	// Negative control: with Touch ID primary and gone, nothing else is
	// tried on its own.
	if err := r.m.SetPrimary(ctxb, "Make Touch ID primary", MethodTouchID); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateNoBiometry(true)
	if _, err := r.unlock("dev"); !errors.Is(err, ErrChosenMethod) {
		t.Fatalf("touch id primary, gone: %v", err)
	}
	r.enc.SimulateNoBiometry(false)
	if err := r.m.SetPrimary(ctxb, "Make the Mac password primary", MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateNoBiometry(true)
	if got := r.mustUnlock("dev"); !bytes.Equal(got, dev) {
		t.Fatal("disk key changed")
	}
	const reason = "Keep dev open"
	res, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: reason})
	if err != nil || res != biometric.Approved || r.touch.lastReason() != reason {
		t.Fatalf("approve: %v %v %q", res, err, r.touch.lastReason())
	}
	if f := r.lastAudit(AuditApproved); f["methods"] != MethodMacPassword {
		t.Fatalf("audit %v", f)
	}
	// Touch ID chosen by hand while it is gone fails; once back, it works.
	if _, err := r.m.Unlock(WithMethod(ctxb, MethodTouchID), "dev", "unlock dev", 0); err == nil {
		t.Fatal("touch id chosen while gone opened the vault")
	}
	r.enc.SimulateNoBiometry(false)
	_ = r.m.Lock("dev")
	if _, err := r.m.Unlock(WithMethod(ctxb, MethodTouchID), "dev", "unlock dev", 0); err != nil {
		t.Fatalf("touch id chosen: %v", err)
	}
	if r.identity().Primary != MethodMacPassword {
		t.Fatal("choosing a backup changed the primary")
	}
}
