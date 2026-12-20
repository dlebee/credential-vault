//go:build manual

package biometric

import (
	"context"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// These tests show a real Touch ID dialog. The owner runs them:
//
//	make -C apps/macos/native biometric
//	go test -tags manual -count=1 -timeout 2m ./apps/macos/native/biometric -run Manual
//
// They are not run by the automated suite.

func TestManualApproveTouch(t *testing.T) {
	a := New()
	res, err := a.Approve(context.Background(), port.Request{
		Reason: "LAB TEST: please TOUCH to approve this biometric check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res != port.Approved {
		t.Fatalf("got %s, want approved", res)
	}
}

func TestManualCancel(t *testing.T) {
	a := New()
	res, err := a.Approve(context.Background(), port.Request{
		Reason: "LAB TEST: please CANCEL this biometric check",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res != port.Cancelled {
		t.Fatalf("got %s, want cancelled", res)
	}
}

func TestManualDeadlineWithdraws(t *testing.T) {
	a := New()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := a.Approve(ctx, port.Request{
		Reason: "LAB TEST: please CANCEL — this prompt should vanish when the wait ends",
	})
	if err == nil {
		t.Fatal("expected context deadline error")
	}
}
