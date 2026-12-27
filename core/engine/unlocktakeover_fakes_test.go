//go:build fakes

package engine_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/vaults"
)

// While a paired app's unlock prompt is up, a second app request is told an
// unlock is under way, and the person's own Unlock press withdraws the
// app's prompt and opens the vault in the person's name.
func TestPersonUnlockTakesOverAnAppsPrompt(t *testing.T) {
	h := newHarness(t)
	h.setup()
	h.approve(1)
	ctx := context.Background()
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	before := len(h.bio.Requests())
	if err := h.bio.SetDelay(time.Minute); err != nil {
		t.Fatal(err)
	}
	h.approve(2)
	appDone := make(chan error, 1)
	go func() {
		appDone <- h.eng.UnlockAfterApproval(ctx, "prod", "unlock vault prod because App asked", 0, nil)
	}()
	waitUntil(t, func() bool { return len(h.bio.Requests()) == before+1 })

	if err := h.eng.UnlockAfterApproval(ctx, "prod", "unlock vault prod because Other asked", 0, nil); !errors.Is(err, engine.ErrUnlockInProgress) {
		t.Fatalf("a second app request during an unlock: %v", err)
	}
	if n := len(h.bio.Requests()); n != before+1 {
		t.Fatalf("the second app request showed a prompt (%d)", n-before)
	}

	if err := h.bio.SetDelay(0); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.Unlock(ctx, "prod", "Unlock vault prod", 0); err != nil {
		t.Fatalf("the person's unlock: %v", err)
	}
	select {
	case err := <-appDone:
		if !errors.Is(err, engine.ErrSuperseded) {
			t.Fatalf("the app's unlock ended with %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the app's unlock did not end")
	}
	reqs := h.bio.Requests()
	if last := reqs[len(reqs)-1].Reason; last != "Unlock vault prod" {
		t.Fatalf("the vault opened under %q", last)
	}
	list, err := h.eng.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range list {
		if v.Name == "prod" && v.State != "open" {
			t.Fatalf("vault state %q after the person's unlock", v.State)
		}
	}
}
