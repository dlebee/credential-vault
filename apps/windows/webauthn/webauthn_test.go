//go:build windows

package webauthn

import (
	"context"
	"errors"
	"testing"

	"github.com/dlebee/credential-vault/apps/windows/keys"
)

// Prompts need a person (see apps/windows/MANUAL.md); this is what does not.
func TestWithoutPrompts(t *testing.T) {
	d := &Desk{}
	ctx := context.Background()
	t.Logf("Windows Hello: %v", d.Ready(ctx, keys.Hello, "", nil))
	t.Logf("security keys: %v", d.Ready(ctx, keys.Key, "", nil))
	if _, err := d.Make(ctx, keys.MakeRequest{Kind: "other", ClientData: []byte("{}")}); err == nil {
		t.Fatal("an unknown kind was asked")
	}
	if _, err := d.Get(ctx, keys.GetRequest{Kind: keys.Key, ClientData: []byte("{}")}); err == nil {
		t.Fatal("asked without a credential")
	}
	gone, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := d.Make(gone, keys.MakeRequest{Kind: keys.Hello, ClientData: []byte("{}")}); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	for code, want := range map[uint32]error{0x80090036: keys.ErrCancelled, 0x8009000F: keys.ErrExcluded, 0x800705B4: keys.ErrTimeout} {
		if err := hresult("x", uintptr(code)); !errors.Is(err, want) {
			t.Fatalf("0x%X: %v", code, err)
		}
	}
	if hresult("x", 0) != nil || hresult("x", 0x80004005) == nil {
		t.Fatal("results are read wrongly")
	}
}
