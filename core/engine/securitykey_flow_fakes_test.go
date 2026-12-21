//go:build fakes

package engine_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	"github.com/dlebee/credential-vault/core/vaults"
)

func keyHarness(t *testing.T, key *keyfake.Key) *harness {
	t.Helper()
	return newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(key)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "", nil }
	})
}

func keyMethods(t *testing.T, h *harness) int {
	t.Helper()
	st, err := h.eng.UnlockSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, m := range st.Methods {
		if m.Kind == vaults.MethodFIDO2 {
			n++
		}
	}
	return n
}

// Adding a key publishes its steps for the screen, in order.
func TestAddSecurityKeyPublishesSteps(t *testing.T) {
	key := keyfake.NewKey()
	h := keyHarness(t, key)
	h.setup()
	ctx := context.Background()
	for drained := false; !drained; { // events of the setup above
		select {
		case <-h.eng.Events():
		default:
			drained = true
		}
	}
	h.approve(1) // the current rule (Touch ID) approves the change
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	var got []string
	for done := false; !done; {
		select {
		case ev := <-h.eng.Events():
			if ev.Kind == engine.EventUnlockStep {
				got = append(got, ev.Reason+":"+ev.State)
			}
		default:
			done = true
		}
	}
	want := "approve:active,approve:done,register:active,register:done,seal:active,seal:done"
	if strings.Join(got, ",") != want {
		t.Fatalf("steps %v", got)
	}
	if keyMethods(t, h) != 1 {
		t.Fatal("the key was not added")
	}
}

// Cancelling from the screen while the key waits for a touch ends the add
// and stores nothing; the same key can be added right after.
func TestCancelUnlockFlowWhileTheKeyWaits(t *testing.T) {
	key := keyfake.NewKey()
	h := keyHarness(t, key)
	h.setup()
	h.approve(2)
	waiting := make(chan struct{}, 1)
	key.Ask = func(c context.Context, op string) bool {
		select {
		case waiting <- struct{}{}:
		default:
		}
		<-c.Done()
		return false
	}
	res := make(chan error, 1)
	go func() { res <- h.eng.AddUnlockMethod(context.Background(), vaults.MethodFIDO2, "") }()
	select {
	case <-waiting:
	case <-time.After(5 * time.Second):
		t.Fatal("the key was never asked")
	}
	h.eng.CancelUnlockFlow()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("a cancelled add succeeded")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("cancel did not end the add")
	}
	if keyMethods(t, h) != 0 {
		t.Fatal("a cancelled add stored a key")
	}
	key.Ask = nil
	if err := h.eng.AddUnlockMethod(context.Background(), vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("add after cancel: %v", err)
	}
}
