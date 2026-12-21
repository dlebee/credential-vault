package biometric

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

type fakeEval struct {
	mu      sync.Mutex
	reasons []string
	code    int32
	detail  string
	err     error
	block   chan struct{}
	started chan struct{}
}

func (f *fakeEval) evaluate(ctx context.Context, reason string, _ bool) (int32, string, error) {
	f.mu.Lock()
	f.reasons = append(f.reasons, reason)
	code, detail, err := f.code, f.detail, f.err
	block := f.block
	started := f.started
	f.mu.Unlock()
	if started != nil {
		close(started)
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			return codeWithdrawn, "withdrawn", nil
		}
	}
	if ctx.Err() != nil {
		return codeWithdrawn, "withdrawn", nil
	}
	return code, detail, err
}

func TestApproveShowsReasonUnchanged(t *testing.T) {
	fake := &fakeEval{code: codeApproved}
	a := newWith(fake)
	reason := "unlock vault “prod” because Cursor asked: “kubectl get pods”"
	got, err := a.Approve(context.Background(), port.Request{Vault: "prod", Reason: reason})
	if err != nil {
		t.Fatal(err)
	}
	if got != port.Approved {
		t.Fatalf("got %s", got)
	}
	if len(fake.reasons) != 1 || fake.reasons[0] != reason {
		t.Fatalf("shown %q", fake.reasons)
	}
}

func TestApproveRejectsBadReasonWithoutNativeCall(t *testing.T) {
	fake := &fakeEval{code: codeApproved}
	a := newWith(fake)
	_, err := a.Approve(context.Background(), port.Request{Reason: ""})
	if err == nil {
		t.Fatal("expected validate error")
	}
	if len(fake.reasons) != 0 {
		t.Fatal("native evaluate ran")
	}
}

func TestApproveAlreadyDoneContext(t *testing.T) {
	fake := &fakeEval{code: codeApproved}
	a := newWith(fake)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := a.Approve(ctx, port.Request{Reason: "unlock prod"})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
	if len(fake.reasons) != 0 {
		t.Fatal("native evaluate ran")
	}
}

func TestApproveCancelMaps(t *testing.T) {
	fake := &fakeEval{code: codeUserCancel}
	a := newWith(fake)
	got, err := a.Approve(context.Background(), port.Request{Reason: "unlock prod"})
	if err != nil {
		t.Fatal(err)
	}
	if got != port.Cancelled {
		t.Fatalf("got %s", got)
	}
}

func TestApproveUnavailableAndLockout(t *testing.T) {
	for _, code := range []int32{codeUnavailable, codeLockout} {
		fake := &fakeEval{code: code}
		a := newWith(fake)
		got, err := a.Approve(context.Background(), port.Request{Reason: "unlock prod"})
		if err != nil {
			t.Fatal(err)
		}
		if got != port.Unavailable {
			t.Fatalf("code %d got %s", code, got)
		}
	}
}

func TestApproveDeadlineInvalidates(t *testing.T) {
	started := make(chan struct{})
	fake := &fakeEval{code: codeApproved, block: make(chan struct{}), started: started}
	a := newWith(fake)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	got, err := a.Approve(ctx, port.Request{Reason: "unlock prod"})
	if got != "" {
		t.Fatalf("result %s", got)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
}

func TestNewReturnsApprover(t *testing.T) {
	var a port.Approver = New()
	if a == nil {
		t.Fatal("nil")
	}
}

type allowFake struct {
	fakeEval
	allowed []bool
}

func (f *allowFake) evaluate(ctx context.Context, reason string, allow bool) (int32, string, error) {
	f.mu.Lock()
	f.allowed = append(f.allowed, allow)
	f.mu.Unlock()
	return f.fakeEval.evaluate(ctx, reason, allow)
}

func TestApproveHidesThePasswordAndOrPasswordShowsIt(t *testing.T) {
	fake := &allowFake{fakeEval: fakeEval{code: codeApproved}}
	a := newWith(fake)
	ctx := context.Background()
	if _, err := a.Approve(ctx, port.Request{Vault: "dev", Reason: "unlock dev"}); err != nil {
		t.Fatal(err)
	}
	if _, err := a.ApproveOrPassword(ctx, port.Request{Vault: "dev", Reason: "unlock dev."}); err != nil {
		t.Fatal(err)
	}
	if len(fake.allowed) != 2 || fake.allowed[0] || !fake.allowed[1] {
		t.Fatalf("allowPassword calls %v", fake.allowed)
	}
	if fake.reasons[0] != "unlock dev" {
		t.Fatalf("Touch ID prompt text changed: %q", fake.reasons[0])
	}
	if fake.reasons[1] != "unlock dev. Touch ID or your Mac password." {
		t.Fatalf("password prompt text: %q", fake.reasons[1])
	}
}

func TestPasswordReasonStillValidatedAndNeverEmpty(t *testing.T) {
	fake := &allowFake{fakeEval: fakeEval{code: codeApproved}}
	a := newWith(fake)
	if _, err := a.ApproveOrPassword(context.Background(), port.Request{Vault: "dev", Reason: ""}); err == nil {
		t.Fatal("empty reason accepted")
	}
	if len(fake.reasons) != 0 {
		t.Fatalf("a prompt was shown: %q", fake.reasons)
	}
}

func TestPasswordReasonPunctuation(t *testing.T) {
	for in, want := range map[string]string{
		"unlock dev":    "unlock dev. Touch ID or your Mac password.",
		"unlock dev.":   "unlock dev. Touch ID or your Mac password.",
		"unlock dev?":   "unlock dev? Touch ID or your Mac password.",
		"run “kubectl”": "run “kubectl”. Touch ID or your Mac password.",
		"  spaced  ":    "spaced. Touch ID or your Mac password.",
	} {
		if got := PasswordReason(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
	if PasswordReason("") != "" {
		t.Error("empty reason gained text")
	}
}

func TestLongReasonStillWorksWithThePassword(t *testing.T) {
	long := strings.Repeat("a", port.MaxReasonLen-5)
	fake := &allowFake{fakeEval: fakeEval{code: codeApproved}}
	a := newWith(fake)
	if _, err := a.Approve(context.Background(), port.Request{Vault: "dev", Reason: long}); err != nil {
		t.Fatal(err)
	}
	got, err := a.ApproveOrPassword(context.Background(), port.Request{Vault: "dev", Reason: long})
	if err != nil || got != port.Approved {
		t.Fatalf("a reason valid for Approve failed with the password: %v %v", got, err)
	}
	if fake.reasons[1] != long || !fake.allowed[1] {
		t.Fatalf("long reason was altered or password not allowed: %d chars, allowed=%v", len(fake.reasons[1]), fake.allowed)
	}
	if utf8.RuneCountInString(PasswordReason(long)) > port.MaxReasonLen {
		t.Fatal("PasswordReason exceeded the limit")
	}
}
