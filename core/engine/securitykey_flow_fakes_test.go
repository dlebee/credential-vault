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

// A paced flow (the screen's countdown) holds each touch until the go-ahead:
// the PIN comes first, then the step says it is waiting, and the key is not
// touched until ContinueUnlockFlow.
func TestPacedAddWaitsForTheGoAhead(t *testing.T) {
	key := keyfake.NewKey()
	key.SetPIN("4821")
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(key)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "4821", nil }
	})
	h.setup()
	h.approve(1)
	for drained := false; !drained; {
		select {
		case <-h.eng.Events():
		default:
			drained = true
		}
	}
	res := make(chan error, 1)
	go func() { res <- h.eng.AddUnlockMethod(engine.WithPacing(context.Background()), vaults.MethodFIDO2, "") }()
	waitPace := func(step string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case ev := <-h.eng.Events():
				if ev.Kind == engine.EventUnlockStep && ev.Reason == step && ev.State == vaults.StatePace {
					return
				}
			case <-deadline:
				t.Fatalf("no pause before %s", step)
			}
		}
	}
	waitPace("register")
	time.Sleep(100 * time.Millisecond)
	if key.Touches != 0 {
		t.Fatal("the key was touched before the go-ahead")
	}
	h.eng.ContinueUnlockFlow()
	waitPace("seal")
	if key.Touches != 1 {
		t.Fatalf("touches before the second go-ahead: %d, want 1", key.Touches)
	}
	h.eng.ContinueUnlockFlow()
	select {
	case err := <-res:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the add did not finish")
	}
	if key.Touches != 2 {
		t.Fatalf("touches %d, want 2", key.Touches)
	}
}

// A cancelled or failed touch tried again does not ask for the PIN again; the
// PIN is wiped when the flow ends (success, or cancel/back out).
func TestRetryOfATouchReusesThePIN(t *testing.T) {
	key := keyfake.NewKey()
	key.SetPIN("4821")
	asked := 0
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(key)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { asked++; return "4821", nil }
	})
	h.setup()
	ctx := context.Background()

	// Touch 1 is not given: the add fails; trying again succeeds without a PIN prompt.
	key.Touch = false
	h.approve(2)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err == nil {
		t.Fatal("an untouched add succeeded")
	}
	if asked != 1 {
		t.Fatalf("PIN asked %d times for the first attempt, want 1", asked)
	}
	key.Touch = true
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if asked != 1 {
		t.Fatalf("the retry asked for the PIN again (%d)", asked)
	}

	// After success the PIN is gone: a new flow asks again.
	h.approve(2)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	if asked != 2 {
		t.Fatalf("a new flow asked %d times in total, want 2", asked)
	}

	// Cancelling (or Back) after a failure wipes it too.
	key.Touch = false
	h.approve(2)
	_ = h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, "")
	if asked != 3 {
		t.Fatalf("asked %d, want 3", asked)
	}
	h.eng.CancelUnlockFlow()
	key.Touch = true
	h.approve(2)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	if asked != 4 {
		t.Fatalf("after Back the PIN was not asked again (%d)", asked)
	}
}
