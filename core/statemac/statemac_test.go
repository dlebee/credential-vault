package statemac

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

var master = []byte("0123456789abcdef0123456789abcdef")

func keyed(t *testing.T) *Keyring {
	t.Helper()
	k := New()
	if err := k.SetMaster(master); err != nil {
		t.Fatal(err)
	}
	k.SetAdopted(true)
	return k
}

func TestSumBindsLabelAndData(t *testing.T) {
	k := keyed(t)
	a, _ := k.Sum("rules/prod.json", []byte("x"))
	b, _ := k.Sum("rules/dev.json", []byte("x"))
	c, _ := k.Sum("rules/prod.json", []byte("y"))
	if a == b || a == c {
		t.Fatal("MAC does not depend on label and data")
	}
	if err := k.Check("rules/prod.json", []byte("x"), a); err != nil {
		t.Fatal(err)
	}
	if err := k.Check("rules/dev.json", []byte("x"), a); !errors.Is(err, ErrMismatch) {
		t.Fatalf("moved file: %v", err)
	}
	// The same master gives the same key in a new process.
	k2 := keyed(t)
	if err := k2.Check("rules/prod.json", []byte("x"), a); err != nil {
		t.Fatalf("after restart: %v", err)
	}
	// Another master does not.
	k3 := New()
	_ = k3.SetMaster([]byte("another master key of 32 bytes!!"))
	if err := k3.Check("rules/prod.json", []byte("x"), a); !errors.Is(err, ErrMismatch) {
		t.Fatalf("other master: %v", err)
	}
}

func TestCheckStates(t *testing.T) {
	k := New()
	if err := k.Check("f", nil, ""); err != nil {
		t.Fatalf("not adopted, no MAC: %v", err)
	}
	if err := k.Check("f", nil, "00"); !errors.Is(err, ErrNoKey) {
		t.Fatalf("no key: %v", err)
	}
	k.SetAdopted(true)
	if err := k.Check("f", nil, ""); !errors.Is(err, ErrMissing) {
		t.Fatalf("adopted, no MAC: %v", err)
	}
	if mac, err := k.Seal(context.Background(), "f", nil, "r"); err == nil || mac != "" {
		t.Fatalf("seal without key or unlocker: %q %v", mac, err)
	}
}

func TestVerifyReportsOnce(t *testing.T) {
	k := keyed(t)
	var got []Refusal
	k.SetReporter(func(r Refusal) { got = append(got, r) })
	for i := 0; i < 3; i++ {
		err := k.Verify("prod", "rules/prod.json", "rules/prod.json", []byte("x"), "bad")
		if !IsRefused(err) || !errors.Is(err, ErrMismatch) {
			t.Fatalf("verify: %v", err)
		}
	}
	if len(got) != 1 || got[0].Vault != "prod" || got[0].File != "rules/prod.json" {
		t.Fatalf("reports: %+v", got)
	}
	mac, _ := k.Sum("rules/prod.json", []byte("x"))
	if err := k.Verify("prod", "rules/prod.json", "rules/prod.json", []byte("x"), mac); err != nil {
		t.Fatal(err)
	}
	_ = k.Verify("prod", "rules/prod.json", "rules/prod.json", []byte("x"), "bad")
	if len(got) != 2 {
		t.Fatalf("a new refusal after a good check is reported again: %d", len(got))
	}
}

type countApprover struct{ n int }

func (a *countApprover) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	a.n++
	return biometric.Approved, nil
}

func TestApproverUnwrapsWhenKeyMissing(t *testing.T) {
	k := New()
	base := &countApprover{}
	unwraps := 0
	k.SetUnlocker(func(ctx context.Context, reason string) error {
		unwraps++
		if reason == "no" {
			return sealer.ErrNotApproved
		}
		return k.SetMaster(master)
	})
	a := k.Approver(base)
	if res, err := a.Approve(context.Background(), biometric.Request{Reason: "no"}); err != nil || res != biometric.Cancelled {
		t.Fatalf("declined unwrap: %v %v", res, err)
	}
	if res, err := a.Approve(context.Background(), biometric.Request{Reason: "pair"}); err != nil || res != biometric.Approved {
		t.Fatalf("unwrap: %v %v", res, err)
	}
	if !k.HasKey() || unwraps != 2 || base.n != 0 {
		t.Fatalf("key=%v unwraps=%d base=%d", k.HasKey(), unwraps, base.n)
	}
	if _, err := a.Approve(context.Background(), biometric.Request{Reason: "again"}); err != nil {
		t.Fatal(err)
	}
	if unwraps != 2 || base.n != 1 {
		t.Fatalf("with the key in memory the plain prompt is used: unwraps=%d base=%d", unwraps, base.n)
	}
}

func TestJSONRoundTrip(t *testing.T) {
	type file struct {
		A   map[string][]string `json:"a"`
		B   []string            `json:"b,omitempty"`
		MAC string              `json:"mac,omitempty"`
	}
	k := keyed(t)
	f := &file{A: map[string][]string{"z": {"1"}, "a": nil}}
	if err := k.SealJSON(context.Background(), "l", f, &f.MAC, "r"); err != nil {
		t.Fatal(err)
	}
	if f.MAC == "" {
		t.Fatal("no MAC")
	}
	if err := k.CheckJSON("l", f, &f.MAC); err != nil {
		t.Fatal(err)
	}
	f.B = []string{"x"}
	if err := k.CheckJSON("l", f, &f.MAC); !errors.Is(err, ErrMismatch) {
		t.Fatalf("edited: %v", err)
	}
}

func TestGate(t *testing.T) {
	if err := RunGate(context.Background()); err != nil {
		t.Fatal(err)
	}
	calls := 0
	ctx := WithGate(context.Background(), func() error { calls++; return nil })
	ctx = WithGate(ctx, func() error { calls++; return ErrMismatch })
	if err := RunGate(ctx); !errors.Is(err, ErrMismatch) || calls != 2 {
		t.Fatalf("gate: %v calls=%d", err, calls)
	}
}

func TestEphemeralAndClear(t *testing.T) {
	k := NewEphemeral()
	if !k.HasKey() || !k.Adopted() {
		t.Fatal("ephemeral keyring has no key")
	}
	k.Clear()
	if k.HasKey() || k.Adopted() {
		t.Fatal("clear kept the key")
	}
}

type noBase struct{}

func (noBase) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	return biometric.Approved, nil
}

// A request withdrawn while the rule was being asked is an error, even when
// the method reported it as a decline on the way out; a plain decline is
// Cancelled. Neither is ever Approved.
func TestApproverWithdrawnIsAnError(t *testing.T) {
	k := New()
	k.SetUnlocker(func(ctx context.Context, reason string) error {
		return fmt.Errorf("%w: %w", sealer.ErrNotApproved, context.Canceled)
	})
	a := k.Approver(noBase{})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	res, err := a.Approve(ctx, biometric.Request{Reason: "Pair Claude"})
	if err == nil || res == biometric.Approved || !errors.Is(err, context.Canceled) {
		t.Fatalf("withdrawn: %q, %v", res, err)
	}
	k.SetUnlocker(func(ctx context.Context, reason string) error { return sealer.ErrNotApproved })
	res, err = a.Approve(context.Background(), biometric.Request{Reason: "Pair Claude"})
	if err != nil || res != biometric.Cancelled {
		t.Fatalf("declined: %q, %v", res, err)
	}
}

// A key in memory is never replaced: files MACed by the first key keep
// checking, and files MACed with the other key never do.
func TestSetMasterKeepsTheFirstKey(t *testing.T) {
	k := keyed(t)
	fired := 0
	k.OnKey(func() { fired++ })
	mac, _ := k.Sum("rules/prod.json", []byte("x"))

	other := []byte("another master key of 32 bytes!!")
	if err := k.SetMaster(other); !errors.Is(err, ErrOtherKey) {
		t.Fatalf("another master: %v", err)
	}
	if err := k.Check("rules/prod.json", []byte("x"), mac); err != nil {
		t.Fatalf("the first key was replaced: %v", err)
	}
	forged := New()
	_ = forged.SetMaster(other)
	theirs, _ := forged.Sum("rules/prod.json", []byte("y"))
	if err := k.Check("rules/prod.json", []byte("y"), theirs); !errors.Is(err, ErrMismatch) {
		t.Fatalf("a MAC made with the other key checked out: %v", err)
	}
	// The same master again is not an error and tells no watcher.
	if err := k.SetMaster(master); err != nil || fired != 0 {
		t.Fatalf("same master: %v, watchers ran %d times", err, fired)
	}
	// Clear makes room for a new installation's key.
	k.Clear()
	if err := k.SetMaster(other); err != nil || fired != 1 {
		t.Fatalf("after Clear: %v, watchers ran %d times", err, fired)
	}
}

func TestMatches(t *testing.T) {
	k := New()
	if ok, known := k.Matches(master); ok || known {
		t.Fatalf("no key: ok=%v known=%v", ok, known)
	}
	if err := k.SetMaster(master); err != nil {
		t.Fatal(err)
	}
	if ok, known := k.Matches(master); !ok || !known {
		t.Fatalf("same master: ok=%v known=%v", ok, known)
	}
	if ok, known := k.Matches([]byte("another master key of 32 bytes!!")); ok || !known {
		t.Fatalf("another master: ok=%v known=%v", ok, known)
	}
	if ok, known := k.Matches([]byte("short")); ok || known {
		t.Fatalf("unusable master: ok=%v known=%v", ok, known)
	}
}
