//go:build fakes

package engine_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	keyfake "github.com/dlebee/credential-vault/core/fakes/fido2"
	portfido2 "github.com/dlebee/credential-vault/core/ports/fido2"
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
			if ev.Kind == engine.EventSecurityKeyStep {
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
				if ev.Kind == engine.EventSecurityKeyStep && ev.Reason == step && ev.State == vaults.StatePace {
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

// A backup key, from a screen: after the current key approves, the flow waits
// for a key that is not added yet to be plugged in (or Continue). Plugging the
// other key in lets it go on; Continue with only the old key says it is
// already added.
func TestBackupWaitsForTheOtherKey(t *testing.T) {
	a, b := keyfake.NewKey(), keyfake.NewKey()
	a.SetPIN("4821")
	b.SetPIN("4821")
	b.Plugged = false
	tok := keyfake.New(a, b)
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = tok
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "4821", nil }
	})
	h.setup()
	h.approve(1)
	if err := h.eng.AddUnlockMethod(context.Background(), vaults.MethodFIDO2, "Key A"); err != nil {
		t.Fatal(err)
	}
	ctx := engine.WithPacing(context.Background())
	waitFor := func(step, state string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case ev := <-h.eng.Events():
				if ev.Kind == engine.EventSecurityKeyStep && ev.Reason == step && ev.State == state {
					return
				}
			case <-deadline:
				t.Fatalf("no %s/%s", step, state)
			}
		}
	}

	// Plug B in while the flow waits: it goes on and registers B.
	h.approve(1)
	res := make(chan error, 1)
	go func() { res <- h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, "Key B") }()
	waitFor("plug", vaults.StateWait)
	if b.Touches != 0 {
		t.Fatal("key B was used before it was plugged in")
	}
	b.Plugged = true
	waitFor("register", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	waitFor("seal", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	if err := <-res; err != nil {
		t.Fatalf("backup with B: %v", err)
	}
	if b.Touches == 0 {
		t.Fatal("key B was not the one registered")
	}

	// A third add with only the two known keys plugged in: Continue goes on and
	// the add says the key is already added.
	h.approve(1)
	go func() { res <- h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, "again") }()
	waitFor("plug", vaults.StateWait)
	h.eng.ContinueUnlockFlow()
	err := <-res
	if err == nil || !strings.Contains(err.Error(), "already added") {
		t.Fatalf("continue with only known keys: %v", err)
	}
}

// The wizard keeps setup in memory: nothing is written until its last step. The
// backup key joins the draft without asking the first key again; committing
// writes one identity with both keys; aborting (Start over) leaves nothing.
func TestWizardWritesOnceAtTheEnd(t *testing.T) {
	a, b := keyfake.NewKey(), keyfake.NewKey()
	a.SetPIN("1111")
	b.SetPIN("2222")
	b.Plugged = false
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(a, b)
		cfg.SecurityKeyPIN = func(ctx context.Context, _ int) (string, error) {
			if portfido2.KeyName(ctx) == "Security key" {
				return "1111", nil
			}
			return "2222", nil
		}
	})
	ctx := context.Background()
	onDisk := func() bool {
		st, err := h.eng.UnlockSettings(ctx)
		return err == nil && st.RuleFormat
	}

	// Start over after the first key: nothing was written, nothing to undo.
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(vaults.WithDeferredSetup(ctx), vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	if onDisk() {
		t.Fatal("the first key wrote identity.json before the wizard ended")
	}
	h.eng.SetupAbort()
	if onDisk() || h.eng.SetupPending() {
		t.Fatal("start over left setup behind")
	}

	// A full run: first key, backup, commit.
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(vaults.WithDeferredSetup(ctx), vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	touchesA := a.Touches
	b.Plugged = true
	if err := h.eng.AddUnlockMethod(vaults.WithAfterSetup(ctx), vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("the wizard's backup: %v", err)
	}
	if a.Touches != touchesA {
		t.Fatalf("key A was asked again (%d touches, was %d)", a.Touches, touchesA)
	}
	if onDisk() {
		t.Fatal("the backup wrote identity.json before the wizard ended")
	}
	if err := h.eng.SetupCommit(ctx); err != nil {
		t.Fatalf("commit: %v", err)
	}
	st, err := h.eng.UnlockSettings(ctx)
	if err != nil || !st.RuleFormat {
		t.Fatalf("after commit: %v %+v", err, st)
	}
	n := 0
	for _, m := range st.Methods {
		if m.Kind == vaults.MethodFIDO2 {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("%d keys after the wizard, want 2", n)
	}
	// And the committed installation opens with key B alone.
	a.Plugged = false
	h.approve(0)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create a vault with key B alone: %v", err)
	}
}

// stepWaiter waits for a flow event of kind.
func stepWaiter(t *testing.T, h *harness, kind engine.EventKind) func(step, state string) {
	return func(step, state string) {
		t.Helper()
		deadline := time.After(5 * time.Second)
		for {
			select {
			case ev := <-h.eng.Events():
				if ev.Kind == kind && ev.Reason == step && ev.State == state {
					return
				}
			case <-deadline:
				t.Fatalf("no %s/%s", step, state)
			}
		}
	}
}

func offersSecurityKey(h *harness) bool {
	for _, m := range h.eng.SetupOptions(context.Background()).Methods {
		if m.Kind == vaults.MethodFIDO2 {
			return m.Built && m.Availability == "available" && m.Reason == ""
		}
	}
	return false
}

// Setup's first key: offered with no key plugged in, then the flow waits for
// one. Continue without a key keeps waiting, a cancel stores nothing and
// leaves the recovery code waiting, and plugging the key in goes on.
func TestSetupWaitsForTheFirstKey(t *testing.T) {
	key := keyfake.NewKey()
	key.SetPIN("4821")
	key.Plugged = false
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(key)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "4821", nil }
	})
	ctx := engine.WithPacing(vaults.WithDeferredSetup(context.Background()))
	waitFor := stepWaiter(t, h, engine.EventUnlockStep)
	if !offersSecurityKey(h) {
		t.Fatal("setup does not offer a security key with none plugged in")
	}
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	res := make(chan error, 1)
	start := func() { go func() { res <- h.eng.SetupFinish(ctx, vaults.MethodFIDO2) }() }

	start()
	waitFor("swap", vaults.StateWait)
	h.eng.CancelUnlockFlow()
	if err := <-res; err == nil {
		t.Fatal("a cancelled wait finished setup")
	}
	if done, err := h.eng.SetupDone(); err != nil || done {
		t.Fatalf("a cancelled wait stored something: done=%v err=%v", done, err)
	}
	if !h.eng.SetupPending() {
		t.Fatal("a cancelled wait lost the recovery code")
	}

	start()
	waitFor("swap", vaults.StateWait)
	h.eng.ContinueUnlockFlow()
	waitFor("swap", vaults.StateWait)
	key.Plugged = true
	waitFor("swap", vaults.StateDone)
	waitFor("register", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	waitFor("seal", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	if err := <-res; err != nil {
		t.Fatalf("after plugging in: %v", err)
	}
	if err := h.eng.SetupCommit(ctx); err != nil {
		t.Fatal(err)
	}
	if keyMethods(t, h) != 1 {
		t.Fatal("the key was not added")
	}
}

// The first key added from Unlock methods waits the same way.
func TestAddFirstKeyWaitsForIt(t *testing.T) {
	key := keyfake.NewKey()
	key.SetPIN("4821")
	key.Plugged = false
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = keyfake.New(key)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "4821", nil }
	})
	h.setup()
	st, err := h.eng.UnlockSettings(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if why, ok := st.Enrollable[vaults.MethodFIDO2]; !ok || why != "" {
		t.Fatalf("not offered with no key plugged in: %q", why)
	}
	waitFor := stepWaiter(t, h, engine.EventSecurityKeyStep)
	res := make(chan error, 1)
	start := func() {
		h.approve(1)
		go func() {
			res <- h.eng.AddUnlockMethod(engine.WithPacing(context.Background()), vaults.MethodFIDO2, "")
		}()
	}

	start()
	waitFor("plug", vaults.StateWait)
	h.eng.CancelUnlockFlow()
	if err := <-res; err == nil || keyMethods(t, h) != 0 {
		t.Fatalf("cancel while waiting: err=%v, %d keys", err, keyMethods(t, h))
	}

	start()
	waitFor("plug", vaults.StateWait)
	key.Plugged = true
	waitFor("register", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	waitFor("seal", vaults.StatePace)
	h.eng.ContinueUnlockFlow()
	if err := <-res; err != nil {
		t.Fatal(err)
	}
	if keyMethods(t, h) != 1 {
		t.Fatal("the key was not added")
	}
}
