//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	pkfake "github.com/dlebee/credential-vault/core/fakes/passkey"
	"github.com/dlebee/credential-vault/core/ports/passkey"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

const testRP = "keys.example.test"

// withPasskey puts the fake passkey provider into the rig's manager, as the
// app does with the native one.
func (r *rig) withPasskey(rp string) *pkfake.Authenticator {
	r.t.Helper()
	a := pkfake.New()
	r.m.passkey, r.m.passkeyRP = a, rp
	return a
}

// ruledRig is an installation in the rule format with two vaults.
func ruledRig(t *testing.T) (*rig, *pkfake.Authenticator) {
	t.Helper()
	r := newRig(t)
	r.setupV2()
	if !r.identity().ruled() {
		t.Fatal("setup did not produce the rule format")
	}
	pk := r.withPasskey(testRP)
	r.create("dev", "prod")
	return r, pk
}

func (r *rig) addPasskey(id string) {
	r.t.Helper()
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, id, "Credential Vault"); err != nil {
		r.t.Fatalf("enroll: %v", err)
	}
	if err := r.m.AddToRule(ctxb, "Add the passkey", id); err != nil {
		r.t.Fatalf("add to rule: %v", err)
	}
}

// The passkey goes through the same shared paths as any method: registered
// once for the installation, then one more way to meet the one rule.
func TestPasskeyIsGlobalAndOpensTheMasterKey(t *testing.T) {
	r, pk := ruledRig(t)
	dev, prod := r.mustUnlock("dev"), r.mustUnlock("prod")
	recBefore := r.identity().Recovery
	r.addPasskey("iphone")

	id := r.identity()
	if len(id.Methods) != 2 || id.Methods[1].Kind != MethodPasskey || id.Methods[1].ID != "iphone" {
		t.Fatalf("methods: %+v", id.Methods)
	}
	if got := id.Rule.methodIDs(); len(got) != 1 || len(got[0]) != 2 || id.Rule.K != 1 {
		t.Fatalf("rule: k=%d %v", id.Rule.K, got)
	}
	// Recovery record untouched: still mandatory and unchanged.
	if !bytes.Equal(id.Recovery.Blob, recBefore.Blob) || !bytes.Equal(id.Recovery.Salt, recBefore.Salt) {
		t.Fatal("the recovery record changed")
	}
	// Each vault keeps its own disk key.
	if bytes.Equal(dev, prod) {
		t.Fatal("two vaults share a disk key")
	}
	// Restart; Touch ID refuses; the passkey alone opens each vault, and
	// the vault keys are the same ones as before.
	r.m = r.open()
	r.withPasskeyFrom(pk)
	r.touch.set(false)
	before := pk.Sheets()
	if got := r.mustUnlock("dev"); !bytes.Equal(got, dev) {
		t.Fatal("dev opened with another disk key")
	}
	if got := r.mustUnlock("prod"); !bytes.Equal(got, prod) {
		t.Fatal("prod opened with another disk key")
	}
	if pk.Sheets()-before != 2 {
		t.Fatalf("passkey sheets for two unlocks: %d, want 2", pk.Sheets()-before)
	}
	// Opening one vault does not open the other.
	if _, err := r.m.Unlock(ctxb, "dev", "dev", time.Minute); err != nil {
		t.Fatal(err)
	}
	list, err := r.m.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if (v.Name == "dev") != (v.State == StateOpen) {
			t.Fatalf("vault %s state %v after unlocking only dev", v.Name, v.State)
		}
	}
}

func (r *rig) withPasskeyFrom(a *pkfake.Authenticator) { r.m.passkey, r.m.passkeyRP = a, testRP }

// Touch ID still works with the passkey in the rule, and a cancelled passkey
// sheet is not an error while Touch ID answers.
func TestPasskeyAndTouchIDEitherOpens(t *testing.T) {
	r, pk := ruledRig(t)
	r.addPasskey("iphone")
	pk.SetApprove(false)
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("Touch ID with a cancelled passkey: %v", err)
	}
	r.touch.set(false)
	if _, err := r.unlock("dev"); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("both cancelled: %v, want not approved", err)
	}
}

// The recovery code stays valid and mandatory: it is not an option of the
// rule, it opens the master key on its own and refuses while Touch ID works.
func TestPasskeyRecoveryStaysMandatory(t *testing.T) {
	r, pk := ruledRig(t)
	r.addPasskey("iphone")
	if err := r.m.Recover(ctxb, r.code); !errors.Is(err, ErrSealerKeyUsable) {
		t.Fatalf("recovery while Touch ID works: %v", err)
	}
	// Fingerprints changed: Touch ID is dead, the passkey still opens, and
	// recovery brings Touch ID back without changing the rule.
	r.enc.SimulateEnrollmentChange()
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("passkey after the fingerprints changed: %v", err)
	}
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatalf("recovery: %v", err)
	}
	if got := r.identity().Rule.methodIDs(); len(got) != 1 || len(got[0]) != 2 {
		t.Fatalf("rule after recovery: %v", got)
	}
	_ = pk
	if _, err := r.unlock("prod"); err != nil {
		t.Fatalf("unlock after recovery: %v", err)
	}
}

// A build without passkeys (no entitlement) reports unavailable: nothing is
// registered, no sheet is shown, and a rule that already names the passkey
// still opens with Touch ID.
func TestPasskeyUnavailableBuild(t *testing.T) {
	r, pk := ruledRig(t)
	r.addPasskey("iphone")
	pk.SetUnavailable(true)
	if why := r.m.EnrollableKinds(ctxb)[MethodPasskey]; why == "" {
		t.Fatal("an unavailable build reports it can enrol")
	}
	sheets := pk.Sheets()
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, "second", "x"); err == nil {
		t.Fatal("enrolled on a build without passkeys")
	}
	if pk.Sheets() != sheets || len(r.identity().Methods) != 2 {
		t.Fatal("a failed enrolment showed a sheet or wrote a record")
	}
	if u, _ := r.m.MethodsUsable(ctxb); u["iphone"] {
		t.Fatal("the passkey reports usable on a build without passkeys")
	}
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("Touch ID with an unavailable passkey in the rule: %v", err)
	}
	r.touch.set(false)
	if _, err := r.unlock("dev"); err == nil {
		t.Fatal("opened with nothing")
	}
}

func TestPasskeyEnrolmentRefusals(t *testing.T) {
	r, pk := ruledRig(t)
	// No relying party in this build: not enrollable.
	r.m.passkeyRP = ""
	if r.m.EnrollableKinds(ctxb)[MethodPasskey] == "" {
		t.Fatal("no domain configured, yet enrollable")
	}
	r.m.passkeyRP = testRP
	if r.m.EnrollableKinds(ctxb)[MethodPasskey] != "" {
		t.Fatal("a configured build is not enrollable")
	}
	// Cancelled sheet: not approved, nothing written.
	pk.SetApprove(false)
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, "iphone", "x"); !errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("cancelled: %v", err)
	}
	pk.SetApprove(true)
	// No PRF: nothing written.
	pk.SetNoPRF(true)
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, "iphone", "x"); err == nil {
		t.Fatal("enrolled a passkey without PRF")
	}
	pk.SetNoPRF(false)
	if len(r.identity().Methods) != 1 {
		t.Fatal("a refused enrolment wrote a record")
	}
	// Unknown kind, empty id, duplicate id.
	if err := r.m.EnrollMethod(ctxb, "nope", "a", "x"); err == nil {
		t.Fatal("enrolled an unknown kind")
	}
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, "", "x"); err == nil {
		t.Fatal("empty id accepted")
	}
	if err := r.m.EnrollMethod(ctxb, MethodPasskey, MethodTouchID, "x"); err == nil {
		t.Fatal("duplicate id accepted")
	}
	// Earlier format: refused until the move.
	v1 := newRig(t)
	v1.setupV1()
	v1.withPasskey(testRP)
	if err := v1.m.EnrollMethod(ctxb, MethodPasskey, "iphone", "x"); err == nil {
		t.Fatal("enrolled before the move to the unlock rule")
	}
}

// An enrolment that fails after the credential exists says a passkey was
// left behind and writes nothing.
func TestPasskeyEnrolmentNamesLeftoverCredential(t *testing.T) {
	r, _ := ruledRig(t)
	a := &zeroPRF{}
	r.m.passkey = a
	err := r.m.EnrollMethod(ctxb, MethodPasskey, "iphone", "Credential Vault")
	if err == nil || !strings.Contains(err.Error(), "Credential Vault") || !strings.Contains(err.Error(), testRP) {
		t.Fatalf("error does not name the leftover passkey: %v", err)
	}
	if len(r.identity().Methods) != 1 {
		t.Fatal("a record was written")
	}
}

// zeroPRF is a provider that registers fine but returns an all-zero secret.
type zeroPRF struct{}

func (zeroPRF) Available(context.Context) error { return nil }
func (zeroPRF) Register(_ context.Context, rp, _ string) (passkey.Credential, error) {
	return passkey.Credential{ID: []byte("id"), RP: rp}, nil
}
func (zeroPRF) Assert(_ context.Context, _ passkey.Credential, salts [][]byte, _ string) ([][]byte, error) {
	out := make([][]byte, len(salts))
	for i := range out {
		out[i] = make([]byte, passkey.OutputLen)
	}
	return out, nil
}

// If the passkey's PRF output changes (another sharing path was seen to
// give other bytes) the passkey is skipped and Touch ID still opens; with
// Touch ID refused, the unlock fails and nothing opens.
func TestPasskeyDriftIsRefusedNotTrusted(t *testing.T) {
	r, pk := ruledRig(t)
	r.addPasskey("iphone")
	pk.SetDrift(true)
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("Touch ID with a drifting passkey: %v", err)
	}
	r.touch.set(false)
	if _, err := r.unlock("dev"); !errors.Is(err, sealer.ErrKeyInvalidated) {
		t.Fatalf("drifted passkey alone: %v, want key invalidated", err)
	}
	pk.SetDrift(false)
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("passkey after the drift ended: %v", err)
	}
}

func TestRemoveFromRuleKeepsOneMethodAndRegistration(t *testing.T) {
	r, _ := ruledRig(t)
	r.addPasskey("iphone")
	if err := r.m.RemoveFromRule(ctxb, "Stop using the passkey", "iphone"); err != nil {
		t.Fatal(err)
	}
	id := r.identity()
	if got := id.Rule.methodIDs(); len(got[0]) != 1 || got[0][0] != MethodTouchID {
		t.Fatalf("rule: %v", got)
	}
	if _, ok := findMethod(id.Methods, "iphone"); !ok {
		t.Fatal("the method was unregistered")
	}
	if err := r.m.RemoveFromRule(ctxb, "x", MethodTouchID); err == nil {
		t.Fatal("removed the last method from the rule")
	}
	if err := r.m.RemoveFromRule(ctxb, "x", "iphone"); err == nil {
		t.Fatal("removed a method that is not in the rule")
	}
	if err := r.m.AddToRule(ctxb, "x", "ghost"); err == nil {
		t.Fatal("added an unregistered method")
	}
	// Back in again.
	if err := r.m.AddToRule(ctxb, "Use the passkey", "iphone"); err != nil {
		t.Fatal(err)
	}
	if err := r.m.AddToRule(ctxb, "x", "iphone"); err == nil {
		t.Fatal("added a method twice")
	}
}

// A rule that asks for several methods is never widened by the simple add.
func TestAddToRuleRefusesAMultiFactorRule(t *testing.T) {
	r, _ := ruledRig(t)
	r.addPasskey("iphone")
	if err := r.m.SetUnlockRule(ctxb, "two factors", 2, [][]string{{MethodTouchID}, {"iphone"}}); err != nil {
		t.Fatal(err)
	}
	r.addKey("k")
	if err := r.m.AddToRule(ctxb, "x", "k"); err == nil {
		t.Fatal("widened a 2-of-2 rule")
	}
	if err := r.m.RemoveFromRule(ctxb, "x", "iphone"); err == nil {
		t.Fatal("narrowed a 2-of-2 rule")
	}
}

func TestPasskeyRecordHoldsNoSecret(t *testing.T) {
	r, _ := ruledRig(t)
	r.addPasskey("iphone")
	raw := string(r.read("identity.json"))
	if !strings.Contains(raw, "passkey:v1:"+testRP+":") {
		t.Fatal("the record does not name the credential")
	}
	// The sealed share carries a salt and a nonce, never the PRF output.
	for _, o := range r.identity().Rule.Slots[0].Options {
		if o.Method == "iphone" && !bytes.HasPrefix(o.Sealed, []byte(passkeyMagic)) {
			t.Fatal("the sealed share has no passkey header")
		}
	}
}

func TestParsePasskeyRecords(t *testing.T) {
	bad := []string{"", "fido2:v1:0:AAAA", "passkey:v1:", "passkey:v1::AAAA", "passkey:v1:rp", "passkey:v1:rp:", "passkey:v1:rp:!!!"}
	for _, id := range bad {
		if _, err := parsePasskey(MethodRecord{ID: "x", Key: keyRefDisk{ID: id}}); err == nil {
			t.Errorf("accepted %q", id)
		}
	}
	c, err := parsePasskey(MethodRecord{ID: "x", Key: keyRefDisk{ID: "passkey:v1:a.example:AQID"}})
	if err != nil || c.RP != "a.example" || !bytes.Equal(c.ID, []byte{1, 2, 3}) {
		t.Fatalf("good record: %+v, %v", c, err)
	}
}

func TestPasskeyErrorMapping(t *testing.T) {
	m := passkeyMethod{}
	for _, tc := range []struct {
		in   error
		want error
	}{
		{passkey.ErrNotApproved, sealer.ErrNotApproved},
		{passkey.ErrUnavailable, sealer.ErrUnknownKey},
		{passkey.ErrNoPRF, sealer.ErrUnknownKey},
	} {
		if got := m.mapErr(tc.in); !errors.Is(got, tc.want) {
			t.Errorf("%v became %v, want %v", tc.in, got, tc.want)
		}
	}
	other := errors.New("boom")
	if got := m.mapErr(other); got != other {
		t.Errorf("other error changed: %v", got)
	}
}

// A provider that later answers with all zero bytes (no real secret behind
// it) is refused when sealing and when opening, never used as a key.
func TestPasskeyZeroOutputIsRefused(t *testing.T) {
	r, _ := ruledRig(t)
	r.addPasskey("iphone")
	r.m.passkey = zeroPRF{}
	// Removing a method seals nothing, so seal through the full rule editor,
	// which seals every option again. It must refuse and leave the rule.
	before := mustJSON(t, r.identity().Rule)
	if err := r.m.SetUnlockRule(ctxb, "x", 1, [][]string{{MethodTouchID, "iphone"}}); err == nil {
		t.Fatal("re-sealed the rule with a zero passkey secret")
	}
	if !bytes.Equal(mustJSON(t, r.identity().Rule), before) {
		t.Fatal("a refused re-seal changed the rule")
	}
	rec, _ := findMethod(r.identity().Methods, "iphone")
	m := passkeyMethod{p: zeroPRF{}, rp: testRP}
	sealed := r.identity().Rule.Slots[0].Options[1].Sealed
	if _, err := m.Unwrap(ctxb, rec, sealed, "x"); err == nil || errors.Is(err, sealer.ErrKeyInvalidated) {
		t.Fatalf("unwrap with zero output: %v", err)
	}
}
