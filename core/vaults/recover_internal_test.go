//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// Well formed, but not this installation's code.
const otherCode = "legal winner thank year wave sausage worth useful legal winner thank yellow"

// wantAlone checks that kind is the only method and the only way in.
func (r *rig) wantAlone(kind string) {
	r.t.Helper()
	id := r.identity()
	if len(id.Methods) != 1 || id.Methods[0].Kind != kind || id.Methods[0].Added == "" {
		r.t.Fatalf("methods %+v, want one %s", id.Methods, kind)
	}
	if got := describeRule(id.Rule.K, id.Rule.methodIDs()); got != "k=1 "+kind {
		r.t.Fatalf("rule %s", got)
	}
}

// The only method is the Mac password and its key is gone: the 12 words set
// up a new one, of the same kind or another.
func TestRecoverWithOnlyMacPasswordLost(t *testing.T) {
	for _, to := range []string{MethodMacPassword, MethodTouchID} {
		t.Run(to, func(t *testing.T) {
			r := newPwRig(t)
			r.beginSetup()
			if err := r.m.FinishSetup(ctxb, MethodMacPassword); err != nil {
				t.Fatal(err)
			}
			r.create("dev")
			dev := r.mustUnlock("dev")
			if err := r.enc.Delete(ctxb, r.identity().Methods[0].sealerRef()); err != nil {
				t.Fatal(err)
			}
			if _, err := r.unlock("dev"); err == nil {
				t.Fatal("opened without its key")
			}
			if err := r.m.Recover(ctxb, r.code, to); err != nil {
				t.Fatal(err)
			}
			r.wantAlone(to)
			if r.enc.Keys() != 1 || r.touch.lastReason() != RecoverReason {
				t.Fatalf("keys %d, reason %q", r.enc.Keys(), r.touch.lastReason())
			}
			if f := r.lastAudit(AuditRecoveryUsed); f["method"] != to || f["vaults"] != "1" {
				t.Fatalf("audit %v", f)
			}
			if f := r.lastAudit(AuditUnlockRuleReset); f["from"] != "k=1 macpassword" || f["to"] != "k=1 "+to || f["by"] != "recovery-code" {
				t.Fatalf("audit %v", f)
			}
			if !bytes.Equal(r.mustUnlock("dev"), dev) {
				t.Fatal("dev after recovery")
			}
			// The words are not used up.
			if err := r.m.Recover(ctxb, r.code, to); err != nil {
				t.Fatalf("again: %v", err)
			}
		})
	}
}

// keyOnlyRig is an installation whose only method is the security key a.
func keyOnlyRig(t *testing.T) *keyRig {
	t.Helper()
	k := newKeyRig(t)
	k.m.confirm = func(context.Context, string, string, string) error { return nil }
	k.b.Plugged = false
	k.beginSetup()
	if err := k.m.FinishSetup(ctxb, MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	k.create("dev")
	return k
}

// The only method is a security key and it is lost: another key, or Touch ID,
// takes over, and the lost key opens nothing if it is found again.
func TestRecoverWithOnlySecurityKeyLost(t *testing.T) {
	for _, to := range []string{MethodFIDO2, MethodTouchID} {
		t.Run(to, func(t *testing.T) {
			k := keyOnlyRig(t)
			dev := k.mustUnlock("dev")
			k.a.Plugged = false // lost
			if _, err := k.unlock("dev"); err == nil {
				t.Fatal("opened without the key")
			}
			k.b.Plugged = to == MethodFIDO2
			if err := k.m.Recover(ctxb, k.code, to); err != nil {
				t.Fatal(err)
			}
			k.wantAlone(to)
			if !bytes.Equal(k.mustUnlock("dev"), dev) {
				t.Fatal("dev after recovery")
			}
			// Found again, with the new method out of reach.
			k.a.Plugged, k.b.Plugged = true, false
			k.touch.set(false)
			if _, err := k.unlock("dev"); err == nil {
				t.Fatal("the lost key still opens")
			}
		})
	}
}

// The key was only unplugged, or is the one key the person has: the same key
// can be registered again.
func TestRecoverWithTheSameSecurityKey(t *testing.T) {
	k := keyOnlyRig(t)
	dev := k.mustUnlock("dev")
	if err := k.m.Recover(ctxb, k.code, MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	k.wantAlone(MethodFIDO2)
	if !bytes.Equal(k.mustUnlock("dev"), dev) {
		t.Fatal("dev after recovery")
	}
}

// A wrong or mistyped code is refused before the new method asks anything.
func TestRecoverWrongCodeAsksNothing(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	r.create("dev")
	before, keys, prompts := r.read("identity.json"), r.enc.Keys(), r.touch.count()
	for code, want := range map[string]error{otherCode: ErrWrongCode, "legal winner": ErrMalformedCode} {
		if err := r.m.Recover(ctxb, code, MethodMacPassword); !errors.Is(err, want) {
			t.Fatalf("%q: %v", code, err)
		}
	}
	if !bytes.Equal(r.read("identity.json"), before) || r.enc.Keys() != keys || r.touch.count() != prompts {
		t.Fatal("a wrong code changed something or prompted")
	}
	if f := r.lastAudit(AuditRecoveryRejected); f["cause"] == "" {
		t.Fatalf("audit %v", f)
	}
	r.mustUnlock("dev")
}

// The words are right but the new method is not proven: nothing changes, the
// old method still opens, and no key is left behind.
func TestRecoverCancelledEnrolmentChangesNothing(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	r.create("dev")
	before := r.read("identity.json")
	for _, to := range []string{MethodMacPassword, MethodTouchID} {
		r.touch.set(false)
		if err := r.m.Recover(ctxb, r.code, to); !errors.Is(err, sealer.ErrNotApproved) {
			t.Fatalf("%s: %v", to, err)
		}
		r.touch.set(true)
		if !bytes.Equal(r.read("identity.json"), before) || r.enc.Keys() != 1 {
			t.Fatalf("%s: changed, or left a key (%d)", to, r.enc.Keys())
		}
		if f := r.lastAudit(AuditApprovalRefused); f["action"] != "recover" {
			t.Fatalf("%s: audit %v", to, f)
		}
	}
	r.mustUnlock("dev")

	// A security key that is not touched, at registering or at sealing.
	k := keyOnlyRig(t)
	before = k.read("identity.json")
	k.a.Plugged, k.b.Plugged = false, true
	for _, declined := range []string{"register", "unlock"} {
		k.b.Ask = func(_ context.Context, op string) bool { return op != declined }
		if err := k.m.Recover(ctxb, k.code, MethodFIDO2); !errors.Is(err, sealer.ErrNotApproved) {
			t.Fatalf("%s: %v", declined, err)
		}
		if !bytes.Equal(k.read("identity.json"), before) {
			t.Fatalf("%s: identity.json changed", declined)
		}
		if f := k.lastAudit(AuditRecoveryRejected); f["cause"] != "method-not-set-up" || f["method"] != MethodFIDO2 {
			t.Fatalf("%s: audit %v", declined, f)
		}
	}
	k.a.Plugged = true
	k.mustUnlock("dev")
}

// A method this Mac cannot use is refused before the code is looked at.
func TestRecoverToUnavailableMethod(t *testing.T) {
	r := newPwRig(t)
	r.setupV2()
	before := r.read("identity.json")
	r.enc.SimulateNoPassword(true)
	if err := r.m.Recover(ctxb, r.code, MethodMacPassword); !errors.Is(err, sealer.ErrNoPassword) {
		t.Fatalf("no login password: %v", err)
	}
	if err := r.m.Recover(ctxb, r.code, MethodFIDO2); !errors.Is(err, ErrMethodNotAvailable) {
		t.Fatalf("not built: %v", err)
	}
	if !bytes.Equal(r.read("identity.json"), before) || r.enc.Keys() != 1 {
		t.Fatal("changed something")
	}
}

// A new recovery code made while the new method was being set up retires the
// typed one: Recover must not bring it back.
func TestRecoverStopsWhenTheCodeWasReplaced(t *testing.T) {
	k := keyOnlyRig(t)
	k.b.Plugged = false
	replaced := false
	k.a.Ask = func(_ context.Context, op string) bool {
		if op == "register" && !replaced {
			replaced = true
			id := k.identity()
			_, rec, err := sealRecovery(k.m.now(), bytes.Repeat([]byte{7}, keyLen))
			if err != nil {
				t.Error(err)
			}
			id.Recovery = rec
			if err := storeIdentity(k.root, id); err != nil {
				t.Error(err)
			}
		}
		return true
	}
	if err := k.m.Recover(ctxb, k.code, MethodFIDO2); err == nil || !replaced {
		t.Fatalf("err %v, replaced %v", err, replaced)
	}
	if err := k.m.Recover(ctxb, k.code, MethodFIDO2); !errors.Is(err, ErrWrongCode) {
		t.Fatalf("the retired code came back: %v", err)
	}
}
