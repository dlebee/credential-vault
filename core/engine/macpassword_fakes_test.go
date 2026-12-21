//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"github.com/dlebee/credential-vault/core/audit"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/vaults"
)

func checker(a biometric.Availability) *biofake.Checker {
	c := &biofake.Checker{}
	c.Set(a)
	return c
}

// withMacPassword turns the Mac password method on, from the harness's own
// fake enclave, and sets what Touch ID reports.
func withMacPassword(touch biometric.Availability) func(*engine.Config) {
	return func(cfg *engine.Config) {
		cfg.MacPassword = cfg.Sealer.(sealer.PasswordKeys)
		cfg.TouchID = checker(touch)
	}
}

func newPwHarness(t *testing.T, touch biometric.Availability) *harness {
	t.Helper()
	return newHarness(t, withMacPassword(touch))
}

func setupMethod(o engine.SetupOptions, kind string) (engine.SetupMethod, bool) {
	for _, m := range o.Methods {
		if m.Kind == kind {
			return m, true
		}
	}
	return engine.SetupMethod{}, false
}

// Negative control: without MacPassword the method is listed as not built
// and a Mac without Touch ID cannot finish.
func TestSetupOptionsWithoutMacPassword(t *testing.T) {
	h := newHarness(t, func(cfg *engine.Config) { cfg.TouchID = checker(biometric.NotAvailable) })
	o := h.eng.SetupOptions(context.Background())
	m, ok := setupMethod(o, vaults.MethodMacPassword)
	if !ok || m.Built || o.CanFinish {
		t.Fatalf("%+v", o)
	}
}

func TestSetupWithMacPasswordOnAMacWithoutTouchID(t *testing.T) {
	h := newPwHarness(t, biometric.NotAvailable)
	ctx := context.Background()
	o := h.eng.SetupOptions(ctx)
	m, ok := setupMethod(o, vaults.MethodMacPassword)
	if !ok || !m.Built || m.Availability != string(biometric.Available) || !o.CanFinish {
		t.Fatalf("%+v", o)
	}
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(ctx, vaults.MethodTouchID); !errors.Is(err, sealer.ErrNoBiometry) {
		t.Fatalf("touch id: %v", err)
	}
	h.approve(1)
	if err := h.eng.SetupFinish(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	st, err := h.eng.UnlockSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !st.RuleFormat || len(st.Methods) != 1 || st.Methods[0].Kind != vaults.MethodMacPassword || !st.Methods[0].InRule {
		t.Fatalf("%+v", st)
	}
	if st.Methods[0].Usable == nil || !*st.Methods[0].Usable {
		t.Fatalf("usable %v", st.Methods[0].Usable)
	}
}

func TestSetupRefusedWithNoTouchIDAndNoLoginPassword(t *testing.T) {
	h := newPwHarness(t, biometric.NotAvailable)
	h.enc.SimulateNoPassword(true)
	ctx := context.Background()
	o := h.eng.SetupOptions(ctx)
	if m, _ := setupMethod(o, vaults.MethodMacPassword); !m.Built || m.Availability != string(biometric.NotAvailable) || o.CanFinish {
		t.Fatalf("%+v", o)
	}
	if err := h.eng.SetupRecovery(ctx); err == nil {
		t.Fatal("recovery code shown for a setup that cannot finish")
	}
	if h.eng.SetupPending() {
		t.Fatal("pending")
	}
}

func TestAddStopAndUseTheMacPassword(t *testing.T) {
	h := newPwHarness(t, biometric.Available)
	h.setup()
	ctx := context.Background()
	st, err := h.eng.UnlockSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := st.Enrollable[vaults.MethodMacPassword]; !ok || why != "" {
		t.Fatalf("enrollable %v", st.Enrollable)
	}
	h.approve(1) // the current rule (Touch ID) approves the change
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodMacPassword, ""); err != nil {
		t.Fatal(err)
	}
	st, _ = h.eng.UnlockSettings(ctx)
	if len(st.Slots) != 1 || len(st.Slots[0]) != 2 || st.Slots[0][1] != vaults.MethodMacPassword || !st.OtherMethods {
		t.Fatalf("%+v", st)
	}
	// Removing it forgets it; adding it again is a normal add.
	h.approve(1)
	if err := h.eng.RemoveUnlockMethod(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	if st, _ = h.eng.UnlockSettings(ctx); len(st.Methods) != 1 {
		t.Fatalf("after removing: %d methods, want 1", len(st.Methods))
	}
	h.approve(1)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodMacPassword, ""); err != nil {
		t.Fatal(err)
	}
	// Removed and added again: still the plain Mac password, never "macpassword-2".
	st, _ = h.eng.UnlockSettings(ctx)
	for _, m := range st.Methods {
		if m.Kind == vaults.MethodMacPassword && m.ID != vaults.MethodMacPassword {
			t.Fatalf("the Mac password came back as %q", m.ID)
		}
	}
	// Without a login password it is not offered again (as a second one).
	h.enc.SimulateNoPassword(true)
	st, _ = h.eng.UnlockSettings(ctx)
	if st.Enrollable[vaults.MethodMacPassword] == "" {
		t.Fatalf("offered without a login password: %v", st.Enrollable)
	}
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodMacPassword, ""); err == nil {
		t.Fatal("added without a login password")
	}
}

// Set up with the Mac password, then add Touch ID, make it the default and
// use it: someone who started without Touch ID can still pick it later.
func TestAddTouchIDAfterMacPasswordSetup(t *testing.T) {
	h := newPwHarness(t, biometric.Available)
	ctx := context.Background()
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.SetupFinish(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	st, err := h.eng.UnlockSettings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := st.Enrollable[vaults.MethodTouchID]; !ok || why != "" {
		t.Fatalf("Touch ID not offered after a Mac password setup: %v", st.Enrollable)
	}
	h.approve(1) // the Mac password approves widening the rule
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodTouchID, ""); err != nil {
		t.Fatal(err)
	}
	st, _ = h.eng.UnlockSettings(ctx)
	if len(st.Slots) != 1 || len(st.Slots[0]) != 2 || st.Slots[0][1] != vaults.MethodTouchID {
		t.Fatalf("rule after adding Touch ID: %+v", st.Slots)
	}
	h.approve(1)
	if err := h.eng.SetPrimaryMethod(ctx, vaults.MethodTouchID); err != nil {
		t.Fatal(err)
	}
	st, _ = h.eng.UnlockSettings(ctx)
	if st.Primary != vaults.MethodTouchID || st.Asks != "Touch ID" {
		t.Fatalf("primary %q asks %q", st.Primary, st.Asks)
	}
	h.approve(1)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	// Keeping it open is an approval: the default method answers it.
	h.approve(1)
	if err := h.eng.KeepOpen(ctx, "prod", 0); err != nil {
		t.Fatal(err)
	}
	rows, err := h.eng.Audit("_install", audit.Filter{Kind: vaults.AuditApproved})
	if err != nil || len(rows) == 0 {
		t.Fatalf("approvals %v %v", rows, err)
	}
	// Newest first: the keep-open approval.
	if got := rows[0].Fields["methods"]; got != vaults.MethodTouchID {
		t.Fatalf("last approval answered by %q, want touchid", got)
	}
	if q := h.bio.Queued(); q != 0 {
		t.Fatalf("%d approvals left unused", q)
	}
	_ = h.eng.Lock("prod")
}

// On a Mac without a usable sensor Touch ID is not offered, with a plain
// reason and the detail kept apart.
func TestTouchIDNotOfferedWithoutASensor(t *testing.T) {
	h := newPwHarness(t, biometric.NotAvailable)
	ctx := context.Background()
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.SetupFinish(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	st, _ := h.eng.UnlockSettings(ctx)
	if st.Enrollable[vaults.MethodTouchID] != "No Touch ID on this Mac" {
		t.Fatalf("reason %q", st.Enrollable[vaults.MethodTouchID])
	}
	info := st.EnrollInfo[vaults.MethodTouchID]
	if info.NotBuilt || !strings.Contains(info.Detail, "vaults: Touch ID") {
		t.Fatalf("info %+v", info)
	}
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodTouchID, ""); err == nil {
		t.Fatal("added Touch ID on a Mac without it")
	}
}

// Several methods and no default: the app does not pick one, it says a default
// is needed. The default method cannot be removed or stopped; after another
// becomes the default, the old one can go.
func TestTheDefaultMethodCannotBeRemoved(t *testing.T) {
	h := newPwHarness(t, biometric.Available)
	ctx := context.Background()
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.SetupFinish(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodTouchID, ""); err != nil {
		t.Fatal(err)
	}
	st, _ := h.eng.UnlockSettings(ctx)
	if st.Primary != "" || !st.NeedsDefault {
		t.Fatalf("primary %q needsDefault %v: nothing may be picked for the person, and a default is needed", st.Primary, st.NeedsDefault)
	}
	h.approve(1)
	if err := h.eng.SetPrimaryMethod(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatal(err)
	}
	if st, _ = h.eng.UnlockSettings(ctx); st.NeedsDefault || st.Primary != vaults.MethodMacPassword {
		t.Fatalf("after choosing: primary %q needsDefault %v", st.Primary, st.NeedsDefault)
	}
	// The default cannot be removed.
	if err := h.eng.RemoveUnlockMethod(ctx, vaults.MethodMacPassword); !errors.Is(err, vaults.ErrDefaultMethod) {
		t.Fatalf("removing the default: %v, want ErrDefaultMethod", err)
	}
	// Another becomes the default; the old one can go.
	h.approve(1)
	if err := h.eng.SetPrimaryMethod(ctx, vaults.MethodTouchID); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.RemoveUnlockMethod(ctx, vaults.MethodMacPassword); err != nil {
		t.Fatalf("removing a method that is not the default: %v", err)
	}
	st, _ = h.eng.UnlockSettings(ctx)
	if st.Primary != vaults.MethodTouchID || len(st.Methods) != 1 || st.NeedsDefault {
		t.Fatalf("after: primary %q, %d methods", st.Primary, len(st.Methods))
	}
}
