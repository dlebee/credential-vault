//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// optionSealed returns the sealed share of method id in the first slot.
func optionSealed(t *testing.T, id *identityDisk, method string) []byte {
	t.Helper()
	for _, o := range id.Rule.Slots[0].Options {
		if o.Method == method {
			return bytes.Clone(o.Sealed)
		}
	}
	t.Fatalf("%s is not in the rule %v", method, id.Rule.methodIDs())
	return nil
}

// Adding a method to the simple rule seals only for the new method. A spare
// key already in the rule is not asked and may be in a drawer; its sealed
// share stays as it was and still opens every vault.
func TestAddToRuleLeavesOtherMethodsAlone(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev", "prod")
	dev, prod := k.mustUnlock("dev"), k.mustUnlock("prod")
	k.enrol("keyA", k.a)
	k.enrol("keyB", k.b)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	before := k.identity()
	recBefore := mustJSON(t, before.Recovery)
	touchSeal, aSeal := optionSealed(t, before, MethodTouchID), optionSealed(t, before, "keyA")

	// Key A is put away; adding key B must not need it.
	k.a.Plugged = false
	aTouches, bTouches := k.a.Touches, k.b.Touches
	if err := k.m.AddToRule(ctxb, "add key B", "keyB"); err != nil {
		t.Fatalf("add B with A unplugged: %v", err)
	}
	if k.a.Touches != aTouches {
		t.Fatalf("adding B asked key A %d times", k.a.Touches-aTouches)
	}
	if k.b.Touches-bTouches != 1 {
		t.Fatalf("adding B touched B %d times, want 1 (seal)", k.b.Touches-bTouches)
	}
	after := k.identity()
	if got := after.Rule.methodIDs(); len(got) != 1 || strings.Join(got[0], ",") != "touchid,keyA,keyB" {
		t.Fatalf("rule after add: %v", got)
	}
	if !bytes.Equal(optionSealed(t, after, MethodTouchID), touchSeal) || !bytes.Equal(optionSealed(t, after, "keyA"), aSeal) {
		t.Fatal("adding B sealed the other methods again")
	}
	if !bytes.Equal(after.Check, before.Check) {
		t.Fatal("the master key check changed")
	}
	if !bytes.Equal(mustJSON(t, after.Recovery), recBefore) {
		t.Fatal("the recovery record changed with the rule")
	}
	if f := k.lastAudit(AuditUnlockRuleSet); f["from"] != "k=1 touchid,keyA" || f["to"] != "k=1 touchid,keyA,keyB" {
		t.Fatalf("audit: %v", f)
	}

	// Each option still opens every vault on its own, the untouched one too.
	k.touch.set(false)
	k.a.Plugged, k.b.Plugged = true, false
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("key A's kept share did not open dev")
	}
	if err := k.m.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	k.a.Plugged, k.b.Plugged = false, true
	if !bytes.Equal(k.mustUnlock("prod"), prod) {
		t.Fatal("key B's new share did not open prod")
	}
	k.touch.set(true)
}

// Removing a method needs the current rule but seals nothing: the other
// keys need not be plugged in. The last method cannot be removed.
func TestRemoveFromRuleSealsNothing(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	k.enrol("keyB", k.b)
	for _, id := range []string{"keyA", "keyB"} {
		if err := k.m.AddToRule(ctxb, "add "+id, id); err != nil {
			t.Fatal(err)
		}
	}
	aSeal := optionSealed(t, k.identity(), "keyA")
	k.a.Plugged, k.b.Plugged = false, false
	aTouches, bTouches := k.a.Touches, k.b.Touches
	if err := k.m.RemoveFromRule(ctxb, "stop key B", "keyB"); err != nil {
		t.Fatalf("remove B with no key plugged in: %v", err)
	}
	if k.a.Touches != aTouches || k.b.Touches != bTouches {
		t.Fatal("removing a method asked a security key")
	}
	id := k.identity()
	if got := id.Rule.methodIDs(); strings.Join(got[0], ",") != "touchid,keyA" {
		t.Fatalf("rule after remove: %v", got)
	}
	if !bytes.Equal(optionSealed(t, id, "keyA"), aSeal) {
		t.Fatal("removing B sealed key A again")
	}
	if _, ok := findMethod(id.Methods, "keyB"); !ok {
		t.Fatal("removing from the rule unregistered the method")
	}
	k.touch.set(false)
	k.a.Plugged = true
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("key A no longer opens dev")
	}
	k.touch.set(true)
	for _, id := range []string{"keyA"} {
		if err := k.m.RemoveFromRule(ctxb, "stop "+id, id); err != nil {
			t.Fatal(err)
		}
	}
	if err := k.m.RemoveFromRule(ctxb, "stop Touch ID", MethodTouchID); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("removed the last method: %v", err)
	}
}

// A rule written while another change waited on a prompt is not overwritten:
// the change that comes second fails and the first one stays. Before, the
// second write restored the old options and lost the first change (and an
// add checked "simple rule" on a snapshot that might no longer be true).
func TestRuleEditDoesNotOverwriteAConcurrentChange(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	k.enrol("keyA", k.a)
	k.enrol("keyB", k.b)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	// While key B is being touched to seal, someone stops using key A.
	var inner error
	done := false
	k.b.Ask = func(ctx context.Context, op string) bool {
		if !done {
			done = true
			inner = k.m.RemoveFromRule(ctx, "stop key A", "keyA")
		}
		return true
	}
	err := k.m.AddToRule(ctxb, "add key B", "keyB")
	k.b.Ask = nil
	if inner != nil {
		t.Fatalf("the change made during the prompt failed: %v", inner)
	}
	if err == nil || !strings.Contains(err.Error(), "installation changed") {
		t.Fatalf("the second change was written over the first: %v", err)
	}
	if got := k.identity().Rule.methodIDs(); strings.Join(got[0], ",") != "touchid" {
		t.Fatalf("rule: %v, want the concurrent removal kept", got)
	}

	// The same holds for the full rule editor. The change made during the
	// prompt must not touch a security key itself: the fake key holds its
	// lock while it asks for the touch, so a nested call that asks a key
	// would wait on that lock forever. Removing a method seals nothing.
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	done = false
	k.a.Ask = func(ctx context.Context, op string) bool {
		if !done {
			done = true
			inner = k.m.RemoveFromRule(ctx, "stop key A", "keyA")
		}
		return true
	}
	err = k.m.SetUnlockRule(ctxb, "require key A", 2, [][]string{{MethodTouchID}, {"keyA"}})
	k.a.Ask = nil
	if inner != nil {
		t.Fatalf("the change made during the prompt failed: %v", inner)
	}
	if err == nil || !strings.Contains(err.Error(), "installation changed") {
		t.Fatalf("SetUnlockRule wrote over a concurrent change: %v", err)
	}
	if got := k.identity().Rule; got.K != 1 || strings.Join(got.methodIDs()[0], ",") != "touchid" {
		t.Fatalf("rule: k=%d %v, want the concurrent removal kept", got.K, got.methodIDs())
	}
}

// Removing a method is one atomic write of identity.json: the method's record
// and its sealed share leave together, the file stays valid, and the remaining
// methods still open every vault, also after a restart.
func TestRemovingAMethodLeavesAValidIdentity(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	k.enrol("keyB", k.b)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.AddToRule(ctxb, "add key B", "keyB"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.SetPreferredKey(ctxb, "keyB"); err != nil { // key A is the first key, so preferred
		t.Fatal(err)
	}
	// Each kind in turn: a key, then Touch ID (which approves its own removal). The record and its share are gone.
	for _, gone := range []string{"keyA", MethodTouchID} {
		if err := k.m.RemoveMethod(ctxb, "remove "+gone, gone); err != nil {
			t.Fatalf("remove %s: %v", gone, err)
		}
		id := k.identity()
		if _, ok := findMethod(id.Methods, gone); ok {
			t.Fatalf("%s is still registered", gone)
		}
		for _, o := range id.Rule.Slots[0].Options {
			if o.Method == gone {
				t.Fatalf("%s still has a sealed share", gone)
			}
		}
		if err := id.Rule.validate(); err != nil {
			t.Fatalf("the rule after removing %s: %v", gone, err)
		}
		k.reopen(true) // a restart reads the file as written
		if !bytes.Equal(k.mustUnlock("dev"), dev) {
			t.Fatalf("the remaining methods no longer open the vault after removing %s", gone)
		}
	}
}

// A removal that fails at the write leaves the old identity.json byte for byte.
func TestAnInterruptedRemovalLeavesTheOldFile(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	path := identityPath(k.root)
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k.m.testWriteIdentity = func(*identityDisk) error { return errors.New("disk went away") }
	if err := k.m.RemoveMethod(ctxb, "remove key A", "keyA"); err == nil {
		t.Fatal("the removal reported success although the write failed")
	}
	k.m.testWriteIdentity = nil
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("identity.json changed by a failed removal (err %v)", err)
	}
	if left, _ := filepath.Glob(filepath.Join(filepath.Dir(path), ".tmp-*")); len(left) != 0 {
		t.Fatalf("temporary files left behind: %v", left)
	}
	k.reopen(true)
	if _, ok := findMethod(k.identity().Methods, "keyA"); !ok {
		t.Fatal("key A is gone after a failed removal")
	}
}

// An older identity with a method that was stopped (registered, not in the
// rule) still loads and opens; nothing fails because of the unused record.
func TestAnOlderStoppedMethodStillLoads(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	if err := k.m.AddToRule(ctxb, "add key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.RemoveFromRule(ctxb, "stop key A", "keyA"); err != nil {
		t.Fatal(err)
	}
	k.reopen(true)
	id := k.identity()
	if _, ok := findMethod(id.Methods, "keyA"); !ok {
		t.Fatal("the stopped method is not kept in the old format")
	}
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("an unused record broke unlocking")
	}
	// It can still be removed for good.
	if err := k.m.RemoveMethod(ctxb, "remove key A", "keyA"); err != nil {
		t.Fatalf("removing a stopped method: %v", err)
	}
	if _, ok := findMethod(k.identity().Methods, "keyA"); ok {
		t.Fatal("still registered after the removal")
	}
}

// A record of a one-per-Mac method left by an older stop (registered, not in the
// rule) is replaced when the kind is added again: the plain id is free, a
// record that is in the rule is kept, and a security key is never touched.
func TestAStoppedSingleInstanceRecordIsReplaced(t *testing.T) {
	id := &identityDisk{Version: ruleVersion}
	id.Methods = []MethodRecord{{ID: "macpassword", Kind: MethodMacPassword}, {ID: "touchid", Kind: MethodTouchID}, {ID: "fido2", Kind: MethodFIDO2}, {ID: "fido2-2", Kind: MethodFIDO2}}
	id.Rule = &ruleDisk{K: 1, Slots: []slotDisk{{X: 1, Options: []optionDisk{{Method: "touchid"}, {Method: "fido2"}}}}}
	got := withoutStaleRecords(id, MethodMacPassword)
	if _, ok := findMethod(got.Methods, "macpassword"); ok {
		t.Fatal("the stopped Mac password record was kept")
	}
	if err := checkNewMethodIn(got, "macpassword"); err != nil {
		t.Fatalf("the plain id is not free: %v", err)
	}
	if len(got.Methods) != 3 || len(id.Methods) != 4 {
		t.Fatalf("methods %d (after) %d (before): only the stale record may go, and the input is not changed", len(got.Methods), len(id.Methods))
	}
	if kept := withoutStaleRecords(id, MethodTouchID); len(kept.Methods) != 4 {
		t.Fatal("a record that is in the rule was dropped")
	}
	if kept := withoutStaleRecords(id, MethodFIDO2); len(kept.Methods) != 4 {
		t.Fatal("a security key record was dropped")
	}
}
