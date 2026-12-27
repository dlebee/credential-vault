//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	portfido2 "github.com/dlebee/credential-vault/core/ports/fido2"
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

// Setup with a PIN key: registering and sealing are two touches (no third
// one to prove the rule) and the PIN is asked once, not once per touch. A
// wrong PIN is asked again, and is not reused.
func TestSetupWithAPINKeyTouchesTwiceAsksOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		pins  []string // answers in order
		asked int
	}{
		{"right first time", []string{"4821-lab"}, 1},
		{"wrong, then right", []string{"nope", "4821-lab"}, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			k := newKeyRig(t)
			k.a.SetPIN("4821-lab")
			asked := 0
			m, err := Open(Config{Root: k.root, Sealer: k.enc, Approver: bioOK{}, SecurityKeys: k.tok,
				SecurityKeyPIN: func(context.Context, int) (string, error) {
					p := tc.pins[min(asked, len(tc.pins)-1)]
					asked++
					return p, nil
				}})
			if err != nil {
				t.Fatal(err)
			}
			k.m = m
			if err := m.BeginSetup(ctxb, func(string) error { return nil }, func(string) error { return nil }); err != nil {
				t.Fatal(err)
			}
			k.b.Plugged = false
			before := k.a.Touches
			if err := m.FinishSetup(ctxb, MethodFIDO2); err != nil {
				t.Fatal(err)
			}
			if got := k.a.Touches - before; got != 2 {
				t.Fatalf("setup touched the key %d times, want 2 (register, seal)", got)
			}
			if asked != tc.asked {
				t.Fatalf("the PIN was asked %d times, want %d", asked, tc.asked)
			}
		})
	}
}

// Adding a key reports its steps in order, in one flow: the current rule,
// then register, then seal. Nothing is stored until the end.
func TestAddMethodReportsStepsAndStoresOnce(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.b.Plugged = false
	var got []string
	ctx := WithProgress(ctxb, func(p Progress) { got = append(got, p.Step+":"+p.State) })
	if err := k.m.AddMethod(ctx, "Add a security key", MethodFIDO2, "keyA", "key A"); err != nil {
		t.Fatal(err)
	}
	want := []string{"approve:active", "approve:done", "register:active", "register:done", "seal:active", "seal:done"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("steps %v, want %v", got, want)
	}
	id := k.identity()
	if len(id.Methods) != 2 || got[0] == "" {
		t.Fatalf("methods %v", id.Methods)
	}
	if ids := id.Rule.methodIDs(); len(ids) != 1 || len(ids[0]) != 2 {
		t.Fatalf("rule %v: the key is one more way in", ids)
	}
	if k.a.Touches != 2 {
		t.Fatalf("the key was touched %d times, want 2", k.a.Touches)
	}
}

// Backing out in the middle (here, while the key waits for its first touch)
// leaves the methods, the rule and the files as they were.
func TestAddMethodCancelledStoresNothing(t *testing.T) {
	for _, stage := range []string{"register", "seal"} {
		t.Run(stage, func(t *testing.T) {
			k := newKeyRig(t)
			k.setupV2()
			k.b.Plugged = false
			before, err := os.ReadFile(filepath.Join(k.root, "identity.json"))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(ctxb)
			defer cancel()
			n := 0
			k.a.Ask = func(c context.Context, op string) bool {
				n++
				if (stage == "register" && n == 1) || (stage == "seal" && n == 2) {
					cancel()
					<-c.Done()
					return false
				}
				return true
			}
			if err := k.m.AddMethod(ctx, "Add a security key", MethodFIDO2, "keyA", "key A"); err == nil {
				t.Fatal("a cancelled add succeeded")
			}
			after, _ := os.ReadFile(filepath.Join(k.root, "identity.json"))
			if !bytes.Equal(before, after) {
				t.Fatal("a cancelled add changed identity.json")
			}
			if len(k.identity().Methods) != 1 {
				t.Fatal("a cancelled add left a method behind")
			}
			// And it can be added after.
			k.a.Ask = nil
			if err := k.m.AddMethod(ctxb, "Add a security key", MethodFIDO2, "keyA", "key A"); err != nil {
				t.Fatalf("add after a cancel: %v", err)
			}
		})
	}
}

// Any number of keys: each is an option of one slot, so any one opens. The
// only ceiling is a sanity limit (MaxPerKind), refused in the core and shown
// in the settings.
func TestSeveralKeysAnyOneOpens(t *testing.T) {
	k := newKeyRig(t)
	c, d := keyfake.NewKey(), keyfake.NewKey()
	k.tok = keyfake.New(k.a, k.b, c, d)
	k.reopen(true)
	k.setupV2()
	k.create("dev")
	disk := k.mustUnlock("dev")
	keys := []*keyfake.Key{k.a, k.b, c, d}
	for i, key := range keys {
		for _, o := range keys {
			o.Plugged = o == key
		}
		if err := k.m.AddMethod(ctxb, "Add a security key", MethodFIDO2, fmt.Sprintf("key%d", i), "k"); err != nil {
			t.Fatalf("key %d: %v", i, err)
		}
	}
	if err := k.m.RemoveFromRule(ctxb, "stop Touch ID", MethodTouchID); err != nil {
		t.Fatal(err)
	}
	for i, key := range keys {
		for _, o := range keys {
			o.Plugged = o == key
		}
		got, err := k.unlock("dev")
		if err != nil {
			t.Fatalf("key %d alone: %v", i, err)
		}
		if !bytes.Equal(got, disk) {
			t.Fatalf("key %d opened a different disk key", i)
		}
	}
	// The sanity ceiling still holds.
	was := MaxPerKind[MethodFIDO2]
	MaxPerKind[MethodFIDO2] = 4
	defer func() { MaxPerKind[MethodFIDO2] = was }()
	if info := k.m.EnrollableInfo(ctxb)[MethodFIDO2]; info.Reason == "" {
		t.Fatal("no reason at the ceiling")
	}
	if err := k.m.AddMethod(ctxb, "Add a security key", MethodFIDO2, "more", "k"); !errors.Is(err, ErrTooManyMethods) {
		t.Fatalf("past the ceiling: %v", err)
	}
}

// A key can be renamed, and removed: the method stays while another key
// remains, and the rule keeps one way in.
func TestRenameAndRemoveKeys(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	k.b.Plugged = false
	if err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "keyA", "Blue YubiKey"); err != nil {
		t.Fatal(err)
	}
	if id := k.identity(); id.Methods[1].Key.Label != "Blue YubiKey" || id.Methods[1].Added == "" {
		t.Fatalf("name or date missing: %+v", id.Methods[1])
	}
	if err := k.m.RenameMethod(ctxb, "keyA", "  Desk key "); err != nil {
		t.Fatal(err)
	}
	if got := k.identity().Methods[1].Key.Label; got != "Desk key" {
		t.Fatalf("name %q", got)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 65), "a\nb"} {
		if err := k.m.RenameMethod(ctxb, "keyA", bad); err == nil {
			t.Fatalf("renamed to %q", bad)
		}
	}
	if err := k.m.RenameMethod(ctxb, "nope", "x"); err == nil {
		t.Fatal("renamed a missing method")
	}
	k.a.Plugged, k.b.Plugged = false, true
	if err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "keyB", "Spare"); err != nil {
		t.Fatal(err)
	}
	if err := k.m.RemoveMethod(ctxb, "Remove the spare", "keyB"); err != nil {
		t.Fatal(err)
	}
	id := k.identity()
	if len(id.Methods) != 2 || len(id.Rule.methodIDs()[0]) != 2 {
		t.Fatalf("after removing keyB: methods %d rule %v", len(id.Methods), id.Rule.methodIDs())
	}
	// Touch ID can leave the rule; the last method cannot be removed.
	if err := k.m.RemoveFromRule(ctxb, "stop Touch ID", MethodTouchID); err != nil {
		t.Fatal(err)
	}
	if err := k.m.RemoveMethod(ctxb, "Remove the last way in", "keyA"); err == nil {
		t.Fatal("removed the only method in the rule")
	}
	if len(k.identity().Methods) != 2 {
		t.Fatal("a refused removal changed the methods")
	}
}

// The same key cannot be added twice: with only that key plugged in the add
// says so and stores nothing; with another key plugged in too, the other one
// is the one registered.
func TestTheSameKeyIsNotAddedTwice(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.b.Plugged = false
	if err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "keyA", "Key A"); err != nil {
		t.Fatal(err)
	}
	before := len(k.identity().Methods)
	err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "dup", "Key A again")
	if !errors.Is(err, portfido2.ErrAlreadyRegistered) {
		t.Fatalf("same key twice: %v", err)
	}
	if len(k.identity().Methods) != before {
		t.Fatal("a duplicate was stored")
	}
	// Both plugged in: key B is registered, not A again.
	k.b.Plugged = true
	if err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "keyB", "Key B"); err != nil {
		t.Fatal(err)
	}
	if k.b.Touches == 0 || len(k.identity().Methods) != before+1 {
		t.Fatalf("key B was not the one added (touches A %d, B %d)", k.a.Touches, k.b.Touches)
	}
	// Now both are registered: adding a third time with only them plugged is refused.
	if err := k.m.AddMethod(ctxb, "Add", MethodFIDO2, "keyC", "again"); !errors.Is(err, portfido2.ErrAlreadyRegistered) {
		t.Fatalf("a third add with both keys known: %v", err)
	}
}

// A security key with a PIN shows who asks and why in its PIN window, with no
// separate confirmation first (PIN, then touch). A key with no PIN has no
// window of its own and keeps the confirmation.
func TestKeyWithAPINHasNoSeparateConfirmation(t *testing.T) {
	for _, withPIN := range []bool{true, false} {
		k := newKeyRig(t)
		if withPIN {
			k.a.SetPIN("4821")
		}
		var reasons []string
		m, err := Open(Config{Root: k.root, Sealer: k.enc, Approver: bioOK{}, SecurityKeys: k.tok,
			SecurityKeyPIN: func(ctx context.Context, _ int) (string, error) {
				reasons = append(reasons, portfido2.Reason(ctx))
				return "4821", nil
			}})
		if err != nil {
			t.Fatal(err)
		}
		k.m = m
		k.b.Plugged = false
		if err := m.BeginSetup(ctxb, func(string) error { return nil }, func(string) error { return nil }); err != nil {
			t.Fatal(err)
		}
		if err := m.FinishSetup(ctxb, MethodFIDO2); err != nil {
			t.Fatal(err)
		}
		conf := &confirmLog{ok: true}
		m.confirm = conf.fn
		reasons = nil
		k.create("dev")
		shown := len(conf.shown())
		if withPIN {
			if shown != 0 {
				t.Fatalf("a key with a PIN showed %d confirmation windows", shown)
			}
			if len(reasons) == 0 || !strings.Contains(reasons[0], "dev") {
				t.Fatalf("the PIN window did not carry who asks and why: %q", reasons)
			}
			// The same at an unlock, which has no confirmation at all.
			reasons = nil
			why := "unlock vault “dev” because Claude Desktop asked: “run kubectl get pods”"
			key, err := m.Unlock(ctxb, "dev", why, 0)
			if err != nil {
				t.Fatal(err)
			}
			wipe(key)
			if len(reasons) != 1 || reasons[0] != why {
				t.Fatalf("the PIN window at an unlock did not say who asks and why: %q", reasons)
			}
		} else if shown == 0 {
			t.Fatal("a key with no PIN showed no confirmation at all")
		}
	}
}
