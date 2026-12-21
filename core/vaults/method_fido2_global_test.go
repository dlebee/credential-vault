//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
)

// keyRig is the global-rule rig (Touch ID fake, one installation) with a
// real Manager that has security-key support: two keys, A and its spare B.
type keyRig struct {
	*rig
	a, b *keyfake.Key
	tok  *keyfake.Token
}

func newKeyRig(t *testing.T) *keyRig {
	t.Helper()
	k := &keyRig{rig: newRig(t), a: keyfake.NewKey(), b: keyfake.NewKey()}
	k.tok = keyfake.New(k.a, k.b)
	k.reopen(true)
	return k
}

// reopen is an app restart; withKeys false is a build without key support.
func (k *keyRig) reopen(withKeys bool) {
	k.t.Helper()
	cfg := Config{Root: k.root, Sealer: k.enc, Approver: bioOK{}}
	if withKeys {
		cfg.SecurityKeys = k.tok
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "", errors.New("no PIN expected") }
	}
	m, err := Open(cfg)
	if err != nil {
		k.t.Fatal(err)
	}
	k.m = m
}

// enrol registers one physical key by plugging in only that one.
func (k *keyRig) enrol(id string, which *keyfake.Key) {
	k.t.Helper()
	other := k.b
	if which == k.b {
		other = k.a
	}
	was := other.Plugged
	other.Plugged = false
	defer func() { other.Plugged = was }()
	if err := k.m.EnrollSecurityKey(ctxb, id, "key "+id); err != nil {
		k.t.Fatalf("enrol %s: %v", id, err)
	}
}

// The security key is global: one registration, one rule, and every vault
// opens with the same two approvals. Disk keys do not change with the rule.
func TestGlobalRuleWithASecurityKey(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev", "prod")
	dev, prod := k.mustUnlock("dev"), k.mustUnlock("prod")
	k.enrol("keyA", k.a)
	if err := k.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	touches := k.a.Touches
	if !bytes.Equal(k.mustUnlock("dev"), dev) || !bytes.Equal(k.mustUnlock("prod"), prod) {
		t.Fatal("a disk key changed with the rule")
	}
	if k.a.Touches-touches != 2 {
		t.Fatalf("two unlocks used %d key touches, want one each", k.a.Touches-touches)
	}
	// An app restart keeps the rule and the registered key.
	k.reopen(true)
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("did not open after a restart")
	}
	k.a.Plugged = false
	for _, v := range []string{"dev", "prod"} {
		if _, err := k.unlock(v); !errors.Is(err, ErrRuleNotMet) {
			t.Fatalf("%s opened without the key: %v", v, err)
		}
	}
	k.a.Plugged = true
	k.touch.set(false) // the key alone is one slot of two
	if _, err := k.unlock("prod"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("the key alone opened a two-method rule: %v", err)
	}
}

// A spare shares the slot: either key answers, and losing one needs no
// change of rule.
func TestGlobalRuleSpareSecurityKey(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	k.enrol("keyB", k.b)
	if err := k.m.SetUnlockRule(ctxb, "key and spare", 2, [][]string{{MethodTouchID}, {"keyA", "keyB"}}); err != nil {
		t.Fatal(err)
	}
	k.a.Plugged = false
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("the spare did not open")
	}
	k.b.Plugged = false
	if _, err := k.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("no key plugged in: %v", err)
	}
}

// Registering a key changes nothing about how vaults open: it is a method,
// not a rule. It is audited, and it needs the installation's unlock settings.
func TestEnrollSecurityKeyOnlyRegisters(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	before := k.identity()
	k.enrol("keyA", k.a)
	after := k.identity()
	if len(after.Methods) != len(before.Methods)+1 {
		t.Fatalf("methods %d -> %d", len(before.Methods), len(after.Methods))
	}
	rec := after.Methods[len(after.Methods)-1]
	if rec.ID != "keyA" || rec.Kind != MethodFIDO2 || !strings.HasPrefix(rec.Key.ID, "fido2:v1:") {
		t.Fatalf("record %+v", rec)
	}
	if !bytes.Equal(mustJSON(t, before.Rule), mustJSON(t, after.Rule)) || !bytes.Equal(before.Check, after.Check) {
		t.Fatal("registering a key changed the rule")
	}
	if f := k.lastAudit(AuditMethodAdded); f["id"] != "keyA" || f["kind"] != MethodFIDO2 {
		t.Fatalf("audit: %v", f)
	}
	// A method id is unique, and nothing was touched for a duplicate.
	touches := k.a.Touches
	if err := k.m.EnrollSecurityKey(ctxb, "keyA", "again"); err == nil {
		t.Fatal("a duplicate id was accepted")
	}
	if err := k.m.EnrollSecurityKey(ctxb, MethodTouchID, "x"); err == nil {
		t.Fatal("the Touch ID id was accepted")
	}
	if k.a.Touches != touches {
		t.Fatal("the key was touched for a refused registration")
	}
	if _, err := k.unlock("dev"); err != nil {
		t.Fatalf("Touch ID alone stopped working: %v", err)
	}
}

func TestEnrollSecurityKeyRefusals(t *testing.T) {
	// No key support in this build: a plain message, nothing written.
	r := newRig(t)
	r.setupV2()
	before := r.read("identity.json")
	if err := r.m.EnrollSecurityKey(ctxb, "keyA", "x"); err == nil || !strings.Contains(err.Error(), "not available") {
		t.Fatalf("no support: %v", err)
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a refused registration wrote identity.json")
	}

	// A version 1 installation has to move to the unlock settings first.
	k := newKeyRig(t)
	k.setupV1()
	before = k.read("identity.json")
	if err := k.m.EnrollSecurityKey(ctxb, "keyA", "x"); err == nil {
		t.Fatal("registered on a version 1 installation")
	}
	if k.a.Touches != 0 || !bytes.Equal(k.read("identity.json"), before) {
		t.Fatal("a refused registration touched the key or the file")
	}

	// No key plugged in, a key that is not touched, and a failed write each
	// leave identity.json as it was.
	k = newKeyRig(t)
	k.setupV2()
	before = k.read("identity.json")
	k.a.Plugged, k.b.Plugged = false, false
	if err := k.m.EnrollSecurityKey(ctxb, "keyA", "x"); err == nil {
		t.Fatal("registered with no key plugged in")
	}
	k.a.Plugged, k.a.Touch = true, false
	if err := k.m.EnrollSecurityKey(ctxb, "keyA", "x"); err == nil {
		t.Fatal("registered without a touch")
	}
	k.a.Touch = true
	tried := k.failWrites(true)
	if err := k.m.EnrollSecurityKey(ctxb, "keyA", "x"); !errors.Is(err, errWriteFailed) || *tried != 1 {
		t.Fatalf("failed write: %v (tried %d)", err, *tried)
	}
	k.failWrites(false)
	if !bytes.Equal(k.read("identity.json"), before) {
		t.Fatal("a failed registration changed identity.json")
	}
	cctx, cancel := context.WithCancel(ctxb)
	cancel()
	if err := k.m.EnrollSecurityKey(cctx, "keyA", "x"); err == nil {
		t.Fatal("registered with a cancelled context")
	}
}

// A build that cannot talk to keys (no library, or nil in Config) cannot
// open a rule that needs one: a plain "rule not met", no panic, and the
// vault opens again when the keys are back.
func TestRuleNeedingAKeyWithoutKeySupport(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	if err := k.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	k.reopen(false)
	if _, err := k.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("without key support: %v", err)
	}
	// The record stays registered, but a build that does not know the kind
	// leaves it out of the usable map (the unlock screen has no state for it).
	if k.identity().Methods[len(k.identity().Methods)-1].ID != "keyA" {
		t.Fatal("the registered key is gone from identity.json")
	}
	usable, err := k.m.MethodsUsable(ctxb)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := usable["keyA"]; ok {
		t.Fatal("a method this build cannot run was reported")
	}
	k.reopen(true)
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("did not open once key support was back")
	}
}

// The recovery code still opens everything when the key is lost for good,
// and a reset to Touch ID alone is an explicit step (the key is not dropped
// silently).
func TestLostSecurityKeyNeedsAnExplicitReset(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	dev := k.mustUnlock("dev")
	k.enrol("keyA", k.a)
	if err := k.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	k.a.Reset() // lost: the physical key forgot its credential
	if _, err := k.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("a reset key opened: %v", err)
	}
	if err := k.m.ResetUnlockRule(ctxb, k.code, 1, touchIDOnly()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("the vault changed with the rule reset")
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
