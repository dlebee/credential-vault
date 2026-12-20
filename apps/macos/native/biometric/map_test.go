package biometric

import (
	"context"
	"errors"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

func TestMapNativeResults(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name   string
		code   int32
		want   port.Result
		errNil bool
	}{
		{"approved", codeApproved, port.Approved, true},
		{"user cancel", codeUserCancel, port.Cancelled, true},
		{"system cancel", codeSystemCancel, port.Cancelled, true},
		{"app cancel", codeAppCancel, port.Cancelled, true},
		{"failed", codeFailed, port.Cancelled, true},
		{"unavailable", codeUnavailable, port.Unavailable, true},
		{"lockout", codeLockout, port.Unavailable, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := mapNative(ctx, tc.code, "")
			if tc.errNil && err != nil {
				t.Fatalf("err %v", err)
			}
			if got != tc.want {
				t.Fatalf("got %s want %s", got, tc.want)
			}
			if !got.Valid() {
				t.Fatal("result not valid")
			}
		})
	}
}

func TestMapNativeWithdrawnUsesContext(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	got, err := mapNative(ctx, codeWithdrawn, "withdrawn")
	if got != "" {
		t.Fatalf("result %s", got)
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}

func TestMapNativeDeadlineBeatsNativeCode(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Nanosecond)
	defer cancel()
	time.Sleep(time.Millisecond)
	got, err := mapNative(ctx, codeApproved, "")
	if got != "" {
		t.Fatalf("approved leaked after deadline: %s", got)
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err %v", err)
	}
}

func TestMapNativeUnknownIsError(t *testing.T) {
	got, err := mapNative(context.Background(), codeError, "sensor failed")
	if got != "" {
		t.Fatalf("result %s", got)
	}
	if err == nil {
		t.Fatal("expected error")
	}
}
