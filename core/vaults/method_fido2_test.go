//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// keyEnv is Touch ID (a fake enclave) plus a security key and its spare, as
// one set of built-in methods.
type keyEnv struct {
	*ruleEnv
	a, b *keyfake.Key
	tok  *keyfake.Token
	pin  string
	asks int
}

func newKeyEnv(t *testing.T) *keyEnv {
	t.Helper()
	env := &keyEnv{ruleEnv: newRuleEnv(t, "touchid"), a: keyfake.NewKey(), b: keyfake.NewKey()}
	env.tok = keyfake.New(env.a, env.b)
	env.impl[MethodFIDO2] = securityKey{tok: env.tok, ask: func(context.Context, int) (string, error) { env.asks++; return env.pin, nil }}
	return env
}

// enrol registers whichever key is the only one plugged in.
func (e *keyEnv) enrol(t *testing.T, id string, which *keyfake.Key) {
	t.Helper()
	other := e.b
	if which == e.b {
		other = e.a
	}
	was := other.Plugged
	other.Plugged = false
	rec, err := EnrollSecurityKey(bg, e.tok, e.impl[MethodFIDO2].(securityKey).ask, id, "key "+id)
	other.Plugged = was
	if err != nil {
		t.Fatal(err)
	}
	e.recs = append(e.recs, rec)
}

func TestSecurityKeyAloneOpensAndCountsTouches(t *testing.T) {
	env := newKeyEnv(t)
	env.enrol(t, "keyA", env.a)
	master := randDisk(t)
	before := env.a.Touches
	r, err := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	if err != nil {
		t.Fatal(err)
	}
	if env.a.Touches-before != 1 {
		t.Fatalf("sealing used %d touches, want 1", env.a.Touches-before)
	}
	got, used, err := openRule(bg, env.impl, env.recs, r, masterCheckLabel, checkOf(master, masterCheckLabel), "unlock vaults")
	if err != nil || !bytes.Equal(got, master) || len(used) != 1 || used[0] != "keyA" {
		t.Fatalf("open: %v %v", used, err)
	}
}

// Every seal draws its own salt, so two sealed blobs of one master key under
// one key differ (changing the rule reseals), and a share cannot be swapped
// in from another installation's rule.
func TestSecurityKeyEachSealGetsItsOwnSalt(t *testing.T) {
	env := newKeyEnv(t)
	env.enrol(t, "keyA", env.a)
	master, other := randDisk(t), randDisk(t)
	r1, err1 := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	r2, err2 := protect(bg, env.impl, env.recs, other, 1, [][]string{{"keyA"}})
	r3, err3 := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	if err1 != nil || err2 != nil || err3 != nil {
		t.Fatal(err1, err2, err3)
	}
	s1, s2, s3 := r1.Slots[0].Options[0].Sealed, r2.Slots[0].Options[0].Sealed, r3.Slots[0].Options[0].Sealed
	if bytes.Equal(s1[4:36], s2[4:36]) || bytes.Equal(s1[4:36], s3[4:36]) {
		t.Fatal("two seals got the same salt")
	}
	// Another installation's rule does not open under this master's check.
	if _, _, err := openRule(bg, env.impl, env.recs, r2, masterCheckLabel, checkOf(master, masterCheckLabel), "x"); err == nil {
		t.Fatal("opened with another installation's check")
	}
	// Swap the sealed share in from the other installation: the blob opens
	// (same credential), the rule's check refuses.
	r1.Slots[0].Options[0].Sealed = s2
	if _, _, err := openRule(bg, env.impl, env.recs, r1, masterCheckLabel, checkOf(master, masterCheckLabel), "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("swapped share: %v", err)
	}
}

func TestSecurityKeyTouchIDAndKeyWithSpare(t *testing.T) {
	env := newKeyEnv(t)
	env.enrol(t, "keyA", env.a)
	env.enrol(t, "keyB", env.b)
	master := randDisk(t)
	// Touch ID and (key A or its spare B): K=2 over two slots.
	r, err := protect(bg, env.impl, env.recs, master, 2, [][]string{{"touchid"}, {"keyA", "keyB"}})
	if err != nil {
		t.Fatal(err)
	}
	chk := checkOf(master, masterCheckLabel)
	open := func() ([]string, error) {
		_, used, err := openRule(bg, env.impl, env.recs, r, masterCheckLabel, chk, "unlock vaults")
		return used, err
	}
	if used, err := open(); err != nil || used[1] != "keyA" {
		t.Fatalf("touch + A: %v %v", used, err)
	}
	env.a.Plugged = false // A lost: the spare opens the same slot
	if used, err := open(); err != nil || used[1] != "keyB" {
		t.Fatalf("touch + spare: %v %v", used, err)
	}
	env.b.Plugged = false // no key at all: Touch ID alone is not enough
	if _, err := open(); !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrUnknownKey) {
		t.Fatalf("no key: %v", err)
	}
	env.a.Plugged, env.b.Plugged = true, true
	env.appr["touchid"].set(false) // keys alone are one slot
	if _, err := open(); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("keys without Touch ID opened: %v", err)
	}
}

func TestSecurityKeyNotTouchedAndWrongKey(t *testing.T) {
	env := newKeyEnv(t)
	env.enrol(t, "keyA", env.a)
	master := randDisk(t)
	r, _ := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	chk := checkOf(master, masterCheckLabel)
	env.a.Touch = false
	if _, _, err := openRule(bg, env.impl, env.recs, r, masterCheckLabel, chk, "x"); !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, ErrNotApproved) {
		t.Fatalf("not touched: %v", err)
	}
	env.a.Touch = true
	// Only the spare is plugged in and it never held the credential.
	env.a.Plugged = false
	if _, _, err := openRule(bg, env.impl, env.recs, r, masterCheckLabel, chk, "x"); !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrUnknownKey) {
		t.Fatalf("wrong key: %v", err)
	}
	// Enrolling with no key plugged in.
	env.b.Plugged = false
	if _, err := EnrollSecurityKey(bg, env.tok, nil, "keyZ", "z"); !errors.Is(err, sealer.ErrUnknownKey) || !errors.Is(err, fido2.ErrNoKey) {
		t.Fatalf("enrol without a key: %v", err)
	}
}

func TestSecurityKeyPIN(t *testing.T) {
	env := newKeyEnv(t)
	env.a.SetPIN("4821-lab")
	env.pin = "4821-lab"
	env.b.Plugged = false
	env.enrol(t, "keyA", env.a)
	if !strings.HasPrefix(env.recs[len(env.recs)-1].Key.ID, "fido2:v1:1:") {
		t.Fatal("a key with a PIN must be enrolled with UV")
	}
	master := randDisk(t)
	r, err := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	if err != nil {
		t.Fatal(err)
	}
	chk := checkOf(master, masterCheckLabel)
	if got, _, err := openRule(bg, env.impl, env.recs, r, masterCheckLabel, chk, "x"); err != nil || !bytes.Equal(got, master) {
		t.Fatalf("open with PIN: %v", err)
	}
	// Wrong PIN until the key blocks: a dead key, said as such.
	env.pin = "nope"
	_, _, err = openRule(bg, env.impl, env.recs, r, masterCheckLabel, chk, "x")
	if !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrKeyInvalidated) || !errors.Is(err, fido2.ErrPINBlocked) {
		t.Fatalf("blocked PIN: %v", err)
	}
	if env.a.Retries() != 0 {
		t.Fatalf("retries = %d", env.a.Retries())
	}
}

func TestSecurityKeyBlobBinding(t *testing.T) {
	env := newKeyEnv(t)
	env.b.Plugged = false
	env.enrol(t, "keyA", env.a)
	sk := env.impl[MethodFIDO2]
	share := randDisk(t)
	blob, err := sk.Wrap(bg, env.recs[len(env.recs)-1], share)
	if err != nil {
		t.Fatal(err)
	}
	rec := env.recs[len(env.recs)-1]
	if got, err := sk.Unwrap(bg, rec, blob, "x"); err != nil || !bytes.Equal(got, share) {
		t.Fatalf("round trip: %v", err)
	}
	moved := rec
	moved.ID = "keyZ" // same credential under another method id
	if _, err := sk.Unwrap(bg, moved, blob, "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("moved blob: %v", err)
	}
	for i := range blob {
		bad := append([]byte{}, blob...)
		bad[i] ^= 1
		if got, err := sk.Unwrap(bg, rec, bad, "x"); err == nil && bytes.Equal(got, share) {
			t.Fatalf("tampered byte %d still opens", i)
		}
	}
	if _, err := sk.Unwrap(bg, rec, blob[:10], "x"); err == nil {
		t.Fatal("short blob accepted")
	}
	if sk.Usable(bg, MethodRecord{ID: "x", Kind: MethodFIDO2, Key: keyRefDisk{ID: "junk"}}) {
		t.Fatal("junk record usable")
	}
	if !sk.Usable(bg, rec) {
		t.Fatal("good record not usable")
	}
}

func TestSecurityKeyErrorsNeverCarrySecrets(t *testing.T) {
	env := newKeyEnv(t)
	env.b.Plugged = false
	env.enrol(t, "keyA", env.a)
	rec := env.recs[len(env.recs)-1]
	sk := env.impl[MethodFIDO2]
	share := randDisk(t)
	blob, _ := sk.Wrap(bg, rec, share)
	env.a.Touch = false
	_, err := sk.Unwrap(bg, rec, blob, "x")
	if err == nil || bytes.Contains([]byte(err.Error()), share) {
		t.Fatalf("error %v", err)
	}
}

func TestSecurityKeyErrorMapping(t *testing.T) {
	boom := errors.New("boom")
	for _, c := range []struct {
		in   error
		want error // nil: passed through unchanged
	}{
		{fido2.ErrNoKey, sealer.ErrUnknownKey},
		{fido2.ErrNoCredential, sealer.ErrUnknownKey},
		{fido2.ErrNotTouched, sealer.ErrNotApproved},
		{fido2.ErrPINInvalid, sealer.ErrNotApproved},
		{fido2.ErrPINNeeded, sealer.ErrNotApproved},
		{fido2.ErrPINAuthBlocked, sealer.ErrNotApproved},
		{context.Canceled, sealer.ErrNotApproved},
		{context.DeadlineExceeded, sealer.ErrNotApproved},
		{fido2.ErrPINBlocked, sealer.ErrKeyInvalidated},
		{boom, nil},
	} {
		got := mapSecurityKeyErr(c.in)
		if !errors.Is(got, c.in) {
			t.Errorf("%v: the original error is lost: %v", c.in, got)
		}
		if c.want != nil && !errors.Is(got, c.want) {
			t.Errorf("%v: want %v, got %v", c.in, c.want, got)
		}
		if c.want == nil && got != c.in {
			t.Errorf("%v: unknown errors must pass through, got %v", c.in, got)
		}
	}
	if mapSecurityKeyErr(nil) != nil {
		t.Fatal("nil became an error")
	}
	// A key without hmac-secret is not a "key gone": registration must show it.
	if errors.Is(mapSecurityKeyErr(fido2.ErrNoHMACSecret), sealer.ErrUnknownKey) {
		t.Fatal("ErrNoHMACSecret was mapped to a soft error")
	}
}

func TestEnrollSecurityKeyRefusesNoID(t *testing.T) {
	env := newKeyEnv(t)
	if _, err := EnrollSecurityKey(bg, env.tok, nil, "", "x"); err == nil {
		t.Fatal("empty id accepted")
	}
	if env.a.Touches != 0 {
		t.Fatal("the key was touched for a bad request")
	}
}

// A reset key loses its credential: the installation still opens by Touch ID, the
// key option is skipped with "unknown key", and a new registration re-seals.
func TestSecurityKeyResetLifecycle(t *testing.T) {
	env := newKeyEnv(t)
	env.b.Plugged = false
	env.enrol(t, "keyA", env.a)
	master := randDisk(t)
	chk := checkOf(master, masterCheckLabel)
	both, err := protect(bg, env.impl, env.recs, master, 1, [][]string{{"touchid", "keyA"}})
	if err != nil {
		t.Fatal(err)
	}
	keyOnly, err := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA"}})
	if err != nil {
		t.Fatal(err)
	}
	env.a.Reset()
	if _, used, err := openRule(bg, env.impl, env.recs, both, masterCheckLabel, chk, "x"); err != nil || used[0] != "touchid" {
		t.Fatalf("Touch ID still opens: %v %v", used, err)
	}
	if _, _, err := openRule(bg, env.impl, env.recs, keyOnly, masterCheckLabel, chk, "x"); !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrUnknownKey) {
		t.Fatalf("reset key: %v", err)
	}
	// Register the same physical key again under a new id and re-seal.
	env.enrol(t, "keyA2", env.a)
	again, err := protect(bg, env.impl, env.recs, master, 1, [][]string{{"keyA2"}})
	if err != nil {
		t.Fatal(err)
	}
	if got, used, err := openRule(bg, env.impl, env.recs, again, masterCheckLabel, chk, "x"); err != nil || !bytes.Equal(got, master) || used[0] != "keyA2" {
		t.Fatalf("new registration: %v %v", used, err)
	}
}

func TestSecurityKeyCancelledContext(t *testing.T) {
	env := newKeyEnv(t)
	env.b.Plugged = false
	env.enrol(t, "keyA", env.a)
	rec := env.recs[len(env.recs)-1]
	sk := env.impl[MethodFIDO2]
	blob, err := sk.Wrap(bg, rec, randDisk(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	cancel()
	touches := env.a.Touches
	if _, err := sk.Unwrap(ctx, rec, blob, "x"); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("unwrap: %v", err)
	}
	if _, err := sk.Wrap(ctx, rec, randDisk(t)); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("wrap: %v", err)
	}
	if env.a.Touches != touches {
		t.Fatal("a cancelled call touched the key")
	}
}
