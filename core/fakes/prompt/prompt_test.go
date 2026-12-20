//go:build fakes

package prompt_test

import (
	"context"
	"errors"
	"testing"

	fake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

func TestShowAndAskRecovery(t *testing.T) {
	t.Parallel()
	p := fake.New()
	ctx := context.Background()
	if err := p.ShowRecoveryCode(ctx, []byte("AAAA-BBBB")); err != nil {
		t.Fatal(err)
	}
	shown := p.ShownCodes()
	if len(shown) != 1 || string(shown[0]) != "AAAA-BBBB" {
		t.Fatalf("shown %q", shown)
	}
	if err := p.SetShowCancel(true); err != nil {
		t.Fatal(err)
	}
	if err := p.ShowRecoveryCode(ctx, []byte("CCCC-DDDD")); !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("cancel show: %v", err)
	}
	if _, err := p.AskRecoveryCode(ctx); !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("empty ask: %v", err)
	}
	if err := p.ScriptRecovery(fake.Answer{Value: []byte("AAAA-BBBB")}); err != nil {
		t.Fatal(err)
	}
	got, err := p.AskRecoveryCode(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "AAAA-BBBB" {
		t.Fatalf("asked %q", got)
	}
	if err := p.CheckRecoveryCode(ctx, []byte("AAAA-BBBB")); err != nil {
		t.Fatalf("default check: %v", err)
	}
	if err := p.ScriptCheck(fake.CheckAnswer{Mismatch: true}, fake.CheckAnswer{Cancel: true}); err != nil {
		t.Fatal(err)
	}
	if err := p.CheckRecoveryCode(ctx, []byte("AAAA-BBBB")); !errors.Is(err, prompt.ErrMismatch) {
		t.Fatalf("mismatch: %v", err)
	}
	if err := p.CheckRecoveryCode(ctx, []byte("AAAA-BBBB")); !errors.Is(err, prompt.ErrCancelled) {
		t.Fatalf("cancel check: %v", err)
	}
}
