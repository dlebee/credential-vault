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

func TestMapNativeErrContextWins(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	err := mapNativeErr(ctx, "unwrap", codeNotApproved, "cancel")
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v", err)
	}
}
