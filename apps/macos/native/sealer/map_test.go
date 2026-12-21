package sealer

import (
	"context"
	"errors"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

func TestMapNativeErr(t *testing.T) {
	ctx := context.Background()
	if err := mapNativeErr(ctx, "unwrap", codeOK, ""); err != nil {
		t.Fatal(err)
	}
	if err := mapNativeErr(ctx, "unwrap", codeUnknownKey, ""); !errors.Is(err, port.ErrUnknownKey) {
		t.Fatalf("unknown: %v", err)
	}
	if err := mapNativeErr(ctx, "unwrap", codeNotApproved, "userCancel"); !errors.Is(err, port.ErrNotApproved) {
		t.Fatalf("not approved: %v", err)
	}
	if err := mapNativeErr(ctx, "wrap", codeInvalidated, ""); !errors.Is(err, port.ErrKeyInvalidated) {
		t.Fatalf("invalidated: %v", err)
	}
	if err := mapNativeErr(ctx, "unwrap", codeWithdrawn, ""); !errors.Is(err, port.ErrNotApproved) {
		t.Fatalf("withdrawn: %v", err)
	}
}

// No Touch ID, a cancelled prompt and an enclave failure stay three
// different errors: only the first is "Touch ID is not available".
func TestMapNativeErrKeepsCausesApart(t *testing.T) {
	ctx := context.Background()
	noBio := mapNativeErr(ctx, "create", codeNoBiometry, "No identities are enrolled.")
	if !errors.Is(noBio, port.ErrNoBiometry) || errors.Is(noBio, port.ErrNotApproved) || errors.Is(noBio, port.ErrEnclave) {
		t.Fatalf("no biometry: %v", noBio)
	}
	cancel := mapNativeErr(ctx, "unwrap", codeNotApproved, "Canceled by user.")
	if errors.Is(cancel, port.ErrNoBiometry) || !errors.Is(cancel, port.ErrNotApproved) {
		t.Fatalf("cancel: %v", cancel)
	}
	enclave := mapNativeErr(ctx, "create", codeUnavailable, "no Secure Enclave")
	if errors.Is(enclave, port.ErrNoBiometry) || !errors.Is(enclave, port.ErrEnclave) {
		t.Fatalf("enclave: %v", enclave)
	}
	other := mapNativeErr(ctx, "create", codeError, "access control failed")
	if errors.Is(other, port.ErrNoBiometry) || errors.Is(other, port.ErrNotApproved) {
		t.Fatalf("other: %v", other)
	}
}

func TestMapNativeErrContextWins(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := mapNativeErr(ctx, "unwrap", codeNotApproved, "cancel")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}
