//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// switchApprover answers every prompt from one switch, and counts prompts.
type switchApprover struct {
	mu      sync.Mutex
	ok      bool
	prompts int
}

func (a *switchApprover) Approve(context.Context, sealer.Request) (sealer.Result, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prompts++
	if a.ok {
		return sealer.Result{Decision: sealer.Approved}, nil
	}
	return sealer.Result{Decision: sealer.Cancelled}, nil
}

func (a *switchApprover) set(ok bool) { a.mu.Lock(); a.ok = ok; a.mu.Unlock() }

// ruleEnv has three methods of kind touchid backed by three enclaves, so a
// test can make one fail while the others answer. They stand in for Touch
// ID, a security key and its spare.
type ruleEnv struct {
	impl map[string]Method
	recs []MethodRecord
	appr map[string]*switchApprover
	encl map[string]*sealfake.Enclave
}

// multi routes each MethodRecord to its own enclave by key label.
type multi struct{ e map[string]*sealfake.Enclave }

func (m multi) pick(rec MethodRecord) touchID { return touchID{m.e[rec.Key.Label]} }
func (m multi) Kind() string                  { return MethodTouchID }
func (m multi) Prompt() PromptOptions         { return PromptOptions{} }
func (m multi) Wrap(ctx context.Context, rec MethodRecord, s []byte) ([]byte, error) {
	return m.pick(rec).Wrap(ctx, rec, s)
}
func (m multi) Unwrap(ctx context.Context, rec MethodRecord, b []byte, r string) ([]byte, error) {
	return m.pick(rec).Unwrap(ctx, rec, b, r)
}
func (m multi) Usable(ctx context.Context, rec MethodRecord) bool {
	return m.pick(rec).Usable(ctx, rec)
}

func newRuleEnv(t *testing.T, ids ...string) *ruleEnv {
	t.Helper()
	env := &ruleEnv{appr: map[string]*switchApprover{}, encl: map[string]*sealfake.Enclave{}}
	mu := multi{e: env.encl}
	for _, id := range ids {
		a := &switchApprover{ok: true}
		e := sealfake.New(a)
		ref, err := e.CreateKey(context.Background(), id)
		if err != nil {
			t.Fatal(err)
		}
		env.appr[id], env.encl[id] = a, e
		env.recs = append(env.recs, MethodRecord{ID: id, Kind: MethodTouchID, Key: keyRefDisk{ID: ref.ID, Label: ref.Label}})
	}
	env.impl = map[string]Method{MethodTouchID: mu}
	return env
}

func randDisk(t *testing.T) []byte {
	d := make([]byte, keyLen)
	if _, err := rand.Read(d); err != nil {
		t.Fatal(err)
	}
	return d
}

var bg = context.Background()

func TestRuleTouchIDAlone(t *testing.T) {
	env := newRuleEnv(t, "touchid")
	disk := randDisk(t)
	r, err := protect(bg, env.impl, env.recs, disk, 1, [][]string{{"touchid"}})
	if err != nil {
		t.Fatal(err)
	}
	if env.appr["touchid"].prompts != 0 {
		t.Fatal("protecting prompted")
	}
	got, used, err := openRule(bg, env.impl, env.recs, r, "dev", checkOf(disk, "dev"), "unlock dev")
	if err != nil || !bytes.Equal(got, disk) || len(used) != 1 || used[0] != "touchid" {
		t.Fatalf("open: %v %v", used, err)
	}
	if env.appr["touchid"].prompts != 1 {
		t.Fatalf("prompts = %d, want 1", env.appr["touchid"].prompts)
	}
	env.appr["touchid"].set(false)
	_, _, err = openRule(bg, env.impl, env.recs, r, "dev", checkOf(disk, "dev"), "unlock dev")
	if !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, ErrNotApproved) {
		t.Fatalf("cancelled: want ErrRuleNotMet wrapping ErrNotApproved, got %v", err)
	}
}

// Touch ID and (key A or key B): the spare is an option in the key's slot.
func TestRuleSpareKeyCountsOnce(t *testing.T) {
	env := newRuleEnv(t, "touchid", "keyA", "keyB")
	disk := randDisk(t)
	r, err := protect(bg, env.impl, env.recs, disk, 2, [][]string{{"touchid"}, {"keyA", "keyB"}})
	if err != nil {
		t.Fatal(err)
	}
	chk := checkOf(disk, "prod")
	open := func() ([]byte, []string, error) {
		return openRule(bg, env.impl, env.recs, r, "prod", chk, "unlock prod")
	}
	if got, used, err := open(); err != nil || !bytes.Equal(got, disk) || len(used) != 2 || used[1] != "keyA" {
		t.Fatalf("touch + A: %v %v", used, err)
	}
	env.appr["keyA"].set(false) // key A lost: the spare answers for the same slot
	if got, used, err := open(); err != nil || !bytes.Equal(got, disk) || used[1] != "keyB" {
		t.Fatalf("touch + spare B: %v %v", used, err)
	}
	env.appr["touchid"].set(false) // both keys alone are still one slot: not enough
	env.appr["keyA"].set(true)
	if _, used, err := open(); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("A and B without Touch ID opened: %v %v", used, err)
	}
	// A rule naming a method twice is refused, so a spare can never count twice.
	if _, err := protect(bg, env.impl, env.recs, disk, 2, [][]string{{"keyA"}, {"keyA"}}); err == nil {
		t.Fatal("one method in two slots accepted")
	}
}

func TestRuleTwoOfThree(t *testing.T) {
	env := newRuleEnv(t, "a", "b", "c")
	disk := randDisk(t)
	r, err := protect(bg, env.impl, env.recs, disk, 2, [][]string{{"a"}, {"b"}, {"c"}})
	if err != nil {
		t.Fatal(err)
	}
	chk := checkOf(disk, "v")
	for _, off := range []string{"a", "b", "c"} {
		for _, id := range []string{"a", "b", "c"} {
			env.appr[id].set(id != off)
		}
		if got, _, err := openRule(bg, env.impl, env.recs, r, "v", chk, "x"); err != nil || !bytes.Equal(got, disk) {
			t.Fatalf("without %s: %v", off, err)
		}
	}
	env.appr["b"].set(false)
	env.appr["c"].set(false)
	if _, _, err := openRule(bg, env.impl, env.recs, r, "v", chk, "x"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("one of three opened: %v", err)
	}
}

func TestRuleCheckBindsTheVault(t *testing.T) {
	env := newRuleEnv(t, "touchid")
	dev, prod := randDisk(t), randDisk(t)
	rd, _ := protect(bg, env.impl, env.recs, dev, 1, [][]string{{"touchid"}})
	// prod's file with dev's rule copied in: the shares open, the key is not prod's.
	if _, _, err := openRule(bg, env.impl, env.recs, rd, "prod", checkOf(prod, "prod"), "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("moved rule: %v", err)
	}
	if _, _, err := openRule(bg, env.impl, env.recs, rd, "dev", nil, "x"); !errors.Is(err, ErrSealed) {
		t.Fatalf("missing check: %v", err)
	}
}

func TestRuleKeyGoneAndUsable(t *testing.T) {
	env := newRuleEnv(t, "touchid")
	disk := randDisk(t)
	r, _ := protect(bg, env.impl, env.recs, disk, 1, [][]string{{"touchid"}})
	if !env.impl[MethodTouchID].Usable(bg, env.recs[0]) {
		t.Fatal("a fresh key is not usable")
	}
	env.encl["touchid"].SimulateEnrollmentChange()
	if env.impl[MethodTouchID].Usable(bg, env.recs[0]) {
		t.Fatal("an invalidated key is usable")
	}
	_, _, err := openRule(bg, env.impl, env.recs, r, "dev", checkOf(disk, "dev"), "x")
	if !errors.Is(err, ErrRuleNotMet) || !errors.Is(err, sealer.ErrKeyInvalidated) {
		t.Fatalf("invalidated: %v", err)
	}
	if env.appr["touchid"].prompts != 0 {
		t.Fatal("an invalidated key prompted")
	}
}

func TestRuleValidate(t *testing.T) {
	good := slotDisk{X: 1, Options: []optionDisk{{Method: "a", Sealed: []byte{1}}}}
	for name, r := range map[string]*ruleDisk{
		"nil":        nil,
		"no slots":   {K: 1},
		"k zero":     {K: 0, Slots: []slotDisk{good}},
		"k > slots":  {K: 2, Slots: []slotDisk{good}},
		"x zero":     {K: 1, Slots: []slotDisk{{X: 0, Options: good.Options}}},
		"dup x":      {K: 1, Slots: []slotDisk{good, {X: 1, Options: []optionDisk{{Method: "b", Sealed: []byte{1}}}}}},
		"no options": {K: 1, Slots: []slotDisk{{X: 1}}},
		"empty seal": {K: 1, Slots: []slotDisk{{X: 1, Options: []optionDisk{{Method: "a"}}}}},
		"dup method": {K: 1, Slots: []slotDisk{good, {X: 2, Options: good.Options}}},
	} {
		if err := r.validate(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
	}
	if err := (&ruleDisk{K: 1, Slots: []slotDisk{good}}).validate(); err != nil {
		t.Fatal(err)
	}
}

func TestPromptOptionsPerMethod(t *testing.T) {
	if (touchID{}).Prompt().PasswordFallback {
		t.Fatal("Touch ID must not offer the password fallback (native sheets set it off)")
	}
}

func TestRecoveryCopy(t *testing.T) {
	rm, other := randDisk(t), randDisk(t)
	pub, err := recoveryPublic(rm)
	if err != nil {
		t.Fatal(err)
	}
	disk := randDisk(t)
	blob, err := sealRecoveryCopy(pub, disk, "dev")
	if err != nil {
		t.Fatal(err)
	}
	priv, _ := recoveryPrivate(rm)
	if got, err := openRecoveryCopy(priv, blob, "dev"); err != nil || !bytes.Equal(got, disk) {
		t.Fatalf("open: %v", err)
	}
	if _, err := openRecoveryCopy(priv, blob, "prod"); !errors.Is(err, ErrSealed) {
		t.Fatalf("copy opened under another vault's name: %v", err)
	}
	wrong, _ := recoveryPrivate(other)
	if _, err := openRecoveryCopy(wrong, blob, "dev"); !errors.Is(err, ErrSealed) {
		t.Fatalf("another recovery master opened it: %v", err)
	}
	bad := append([]byte{}, blob...)
	bad[len(bad)-1] ^= 1
	if _, err := openRecoveryCopy(priv, bad, "dev"); !errors.Is(err, ErrSealed) {
		t.Fatal("tampered copy opened")
	}
	if _, err := openRecoveryCopy(priv, blob[:10], "dev"); !errors.Is(err, ErrSealed) {
		t.Fatal("short copy opened")
	}
	pub2, _ := recoveryPublic(rm)
	if recoveryEpoch(pub) != recoveryEpoch(pub2) || recoveryEpoch(pub) == recoveryEpoch(mustPub(t, other)) {
		t.Fatal("epoch is not stable per recovery master")
	}
}

func mustPub(t *testing.T, rm []byte) []byte {
	p, err := recoveryPublic(rm)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
