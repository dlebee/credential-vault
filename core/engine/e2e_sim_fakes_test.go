//go:build fakes && darwin && cgo

package engine_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/native/fido2"
	"github.com/dlebee/credential-vault/core/engine"
	portfido2 "github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/vaults"
)

// simBench drives the FIDO2 simulator (FIDO2_SIMULATOR) through its control
// socket: no windows. Keys confirm on screen unless set to auto; a pending
// request is answered with Approve or Deny from here.
type simBench struct {
	t   *testing.T
	dir string
}

func startSim(t *testing.T) *simBench {
	t.Helper()
	bin := os.Getenv("FIDO2_SIMULATOR")
	if bin == "" {
		t.Skip("FIDO2_SIMULATOR is not set")
	}
	d, err := os.MkdirTemp("", "cve")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	cmd := exec.Command(bin, "-dir", d, "-presence", "screen")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cmd.Process.Kill(); cmd.Wait() })
	for i := 0; i < 100; i++ {
		if _, err := os.Stat(filepath.Join(d, "control.ctl")); err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return &simBench{t: t, dir: d}
}

func (s *simBench) cmd(c map[string]any) map[string]any {
	s.t.Helper()
	conn, err := net.Dial("unix", filepath.Join(s.dir, "control.ctl"))
	if err != nil {
		s.t.Fatal(err)
	}
	defer conn.Close()
	raw, _ := json.Marshal(c)
	fmt.Fprintf(conn, "%s\n", raw)
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		s.t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(line), &out); err != nil {
		s.t.Fatal(err)
	}
	if out["ok"] != true {
		s.t.Fatalf("%v: %v", c, out)
	}
	return out
}

func (s *simBench) plug(id string, on bool) {
	s.cmd(map[string]any{"action": "plug", "id": id, "on": on})
}
func (s *simBench) auto(id string, on bool) {
	s.cmd(map[string]any{"action": "auto", "id": id, "on": on})
}

func (s *simBench) asking(id string) bool {
	for _, k := range s.cmd(map[string]any{"action": "state"})["keys"].([]any) {
		if m := k.(map[string]any); m["id"] == id {
			return m["asking"] == true
		}
	}
	return false
}

// answer waits for a pending request on key id and approves or denies it.
func (s *simBench) answer(id string, approve bool) {
	s.t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if s.asking(id) {
			s.cmd(map[string]any{"action": "approve", "id": id, "on": approve})
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	s.t.Fatalf("key %s was never asked", id)
}

// addKey adds a key to the simulator and returns its id.
func (s *simBench) addKey() string {
	ks := s.cmd(map[string]any{"action": "add"})["keys"].([]any)
	return ks[len(ks)-1].(map[string]any)["id"].(string)
}

func (s *simBench) retries(id string) int {
	for _, k := range s.cmd(map[string]any{"action": "state"})["keys"].([]any) {
		if m := k.(map[string]any); m["id"] == id {
			return int(m["retries"].(float64))
		}
	}
	return -1
}

// The whole thing against the simulator, headless: setup with a first key and
// a backup (nothing written until the end), a third key after setup, the
// failure cases with their messages and a working retry, then unlocking and
// creating vaults with each key, and removing one.
func TestEndToEndAgainstTheSimulator(t *testing.T) {
	sim := startSim(t)
	// PINs by the key's name: A and B are the simulator's own (1234, 5678); a
	// third key it adds gets 3333.
	pins := map[string]string{"Security key": "1234", "Security key 2": "5678", "Security key 3": "3333", "Security key 4": "4444"}
	var wrong int // answer this many PIN prompts wrongly first
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = fido2.NewSocketDir(sim.dir)
		cfg.SecurityKeyPIN = func(ctx context.Context, _ int) (string, error) {
			if wrong > 0 {
				wrong--
				return "0000", nil
			}
			return pins[portfido2.KeyName(ctx)], nil
		}
	})
	ctx := context.Background()
	sim.auto("a", true)
	sim.auto("b", true)
	onDisk := func() bool {
		st, err := h.eng.UnlockSettings(ctx)
		return err == nil && st.RuleFormat
	}
	keys := func() []engine.UnlockMethod {
		st, err := h.eng.UnlockSettings(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var out []engine.UnlockMethod
		for _, m := range st.Methods {
			if m.Kind == vaults.MethodFIDO2 {
				out = append(out, m)
			}
		}
		return out
	}

	// 1. Setup: first key (A), then the backup (B, plugged in with A), Finish.
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(vaults.WithDeferredSetup(ctx), vaults.MethodFIDO2); err != nil {
		t.Fatalf("1: first key: %v", err)
	}
	if onDisk() {
		t.Fatal("1: identity.json was written after the first key")
	}
	sim.plug("b", true)
	if err := h.eng.AddUnlockMethod(vaults.WithAfterSetup(ctx), vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("1: backup: %v", err)
	}
	if onDisk() {
		t.Fatal("1: identity.json was written before Finish")
	}
	if err := h.eng.SetupCommit(ctx); err != nil {
		t.Fatalf("1: finish: %v", err)
	}
	if !onDisk() || len(keys()) != 2 {
		t.Fatalf("1: after Finish: written=%v keys=%d", onDisk(), len(keys()))
	}

	// 2. A third key after setup, with the approval (by key A).
	k2 := sim.addKey()
	sim.auto(k2, true)
	sim.plug(k2, true)
	if err := h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, ""); err != nil {
		t.Fatalf("2: third key: %v", err)
	}
	if len(keys()) != 3 {
		t.Fatalf("2: %d keys, want 3", len(keys()))
	}

	// 3. Failures, each with its message, nothing half-saved, and a retry.
	k3 := sim.addKey()
	sim.auto(k3, false)
	sim.plug(k3, true)
	for _, id := range []string{"a", "b", k2} { // the new key is the only one that can register
		sim.plug(id, false)
	}
	fail := func(name string, want string, run func() error) {
		t.Helper()
		err := run()
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), want) {
			t.Fatalf("3 %s: %v, want %q", name, err, want)
		}
		if len(keys()) != 3 {
			t.Fatalf("3 %s: a failed add left %d keys", name, len(keys()))
		}
	}
	add := func() error {
		// The approval by an added key needs one of them plugged in.
		return h.eng.AddUnlockMethod(ctx, vaults.MethodFIDO2, "")
	}
	// An unplugged key: nothing to approve with.
	fail("unplugged", "key", add)
	sim.plug("a", true)
	// Deny on the first confirm (A approving).
	sim.auto("a", false)
	res := make(chan error, 1)
	go func() { res <- add() }()
	sim.answer("a", false)
	if err := <-res; err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("3 deny on the first confirm: %v", err)
	}
	if len(keys()) != 3 {
		t.Fatal("3: a declined add left a key behind")
	}
	// Deny on the second confirm: A approves, the new key registers, the
	// declined confirmation is on the new key.
	go func() { res <- add() }()
	sim.answer("a", true)
	sim.answer(k3, false)
	if err := <-res; err == nil || !strings.Contains(err.Error(), "declined") {
		t.Fatalf("3 deny on the second confirm: %v", err)
	}
	if len(keys()) != 3 {
		t.Fatal("3: a declined registration left a key behind")
	}
	// A wrong PIN costs a try and is asked again (the prompt is told how many are left).
	sim.auto("a", true)
	sim.auto(k3, true)
	wrong = 1
	if err := add(); err != nil {
		t.Fatalf("3 wrong PIN then right: %v", err)
	}
	if len(keys()) != 4 {
		t.Fatalf("3: %d keys after the retry that worked, want 4", len(keys()))
	}
	if sim.retries("a") != 8 && sim.retries(k3) != 8 {
		t.Log("3: tries were not all restored") // a right PIN resets them
	}

	// 4. Vaults: create and unlock with A, then with B; remove one key, the
	// other still works.
	for _, id := range []string{k2, k3} {
		sim.plug(id, false)
	}
	sim.plug("b", false)
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("4: create with A: %v", err)
	}
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("4: unlock with A: %v", err)
	}
	h.eng.Lock("prod")
	sim.plug("a", false)
	sim.plug("b", true)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("4: unlock with B: %v", err)
	}
	h.eng.Lock("prod")
	ks := keys()
	if err := h.eng.RemoveUnlockMethod(ctx, ks[1].ID); err != nil { // remove B (it approves)
		t.Fatalf("4: remove a key: %v", err)
	}
	if len(keys()) != 3 {
		t.Fatalf("4: %d keys after removing one", len(keys()))
	}
	sim.plug("b", false)
	sim.plug("a", true)
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("4: unlock with A after removing B: %v", err)
	}
}

// The key's PIN/UV auth token is held (in memory, only the token): after the PIN
// once, approvals are touch only. The PIN is asked again after a lock, after an
// unplug (the key drops its token), and always when who can open the vaults
// changes. The key decides the token's lifetime; the simulator's setting is
// exercised by its own tests.
func TestHeldTokenMakesApprovalsTouchOnly(t *testing.T) {
	sim := startSim(t)
	pins := map[string]string{"Security key": "1234", "Security key 2": "5678"}
	asked := 0
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = fido2.NewSocketDir(sim.dir)
		cfg.SecurityKeyPIN = func(ctx context.Context, _ int) (string, error) {
			asked++
			return pins[portfido2.KeyName(ctx)], nil
		}
	})
	ctx := context.Background()
	sim.auto("a", true)
	sim.auto("b", true)
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(vaults.WithDeferredSetup(ctx), vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	sim.plug("b", true)
	if err := h.eng.AddUnlockMethod(vaults.WithAfterSetup(ctx), vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupCommit(ctx); err != nil {
		t.Fatal(err)
	}
	sim.plug("b", false) // key A alone from here

	// Touch only: the token from setup still stands.
	before := asked
	if _, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create: %v", err)
	}
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock: %v", err)
	}
	if asked != before {
		t.Fatalf("create and unlock asked for the PIN %d times with a token held", asked-before)
	}

	// A lock wipes the held tokens: the next unlock asks once, then it is touch only again.
	h.eng.Lock("prod")
	before = asked
	if err := h.eng.Unlock(ctx, "prod", "unlock prod", 0); err != nil {
		t.Fatalf("unlock after a lock: %v", err)
	}
	if asked != before+1 {
		t.Fatalf("after a lock the PIN was asked %d times, want 1", asked-before)
	}
	before = asked
	if _, err := h.eng.CreateVault(ctx, "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("second create: %v", err)
	}
	if asked != before {
		t.Fatalf("a second approval asked for the PIN again (%d)", asked-before)
	}

	// An unplug: the key drops its token, the app is told it is no good (PIN_AUTH_INVALID)
	// and asks once for a fresh one.
	sim.plug("a", false)
	sim.plug("a", true)
	before = asked
	if _, err := h.eng.CreateVault(ctx, "ops", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create after an unplug: %v", err)
	}
	if asked != before+1 {
		t.Fatalf("after an unplug the PIN was asked %d times, want 1", asked-before)
	}

	// Changing who can open the vaults always asks, token or not.
	sim.plug("b", true)
	before = asked
	ks := 0
	st, _ := h.eng.UnlockSettings(ctx)
	for _, m := range st.Methods {
		if m.Kind == vaults.MethodFIDO2 {
			ks++
		}
	}
	if ks != 2 {
		t.Fatalf("%d keys", ks)
	}
	var bID string
	for _, m := range st.Methods {
		if m.Kind == vaults.MethodFIDO2 && m.Label == "Security key 2" {
			bID = m.ID
		}
	}
	if err := h.eng.RemoveUnlockMethod(ctx, bID); err != nil {
		t.Fatalf("remove a key: %v", err)
	}
	if asked <= before {
		t.Fatal("removing a key did not ask for the PIN although a token was held")
	}
}

// confirms counts how many confirmations key id has been asked for.
func (s *simBench) confirms(id string) int {
	n := 0
	for _, k := range s.cmd(map[string]any{"action": "state"})["keys"].([]any) {
		if m := k.(map[string]any); m["id"] == id {
			for _, l := range m["log"].([]any) {
				if strings.HasPrefix(l.(map[string]any)["text"].(string), "Asked to confirm") {
					n++
				}
			}
		}
	}
	return n
}

// twoKeys sets up keys A (first, so preferred) and B, both plugged in.
func twoKeys(t *testing.T) (*simBench, *harness, *[]string) {
	sim := startSim(t)
	pins := map[string]string{"Security key": "1234", "Security key 2": "5678"}
	asked := &[]string{}
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = fido2.NewSocketDir(sim.dir)
		cfg.SecurityKeyPIN = func(ctx context.Context, _ int) (string, error) {
			*asked = append(*asked, portfido2.KeyName(ctx))
			return pins[portfido2.KeyName(ctx)], nil
		}
	})
	ctx := context.Background()
	sim.auto("a", true)
	sim.auto("b", true)
	if err := h.eng.SetupRecovery(ctx); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupFinish(vaults.WithDeferredSetup(ctx), vaults.MethodFIDO2); err != nil {
		t.Fatal(err)
	}
	sim.plug("b", true)
	if err := h.eng.AddUnlockMethod(vaults.WithAfterSetup(ctx), vaults.MethodFIDO2, ""); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.SetupCommit(ctx); err != nil {
		t.Fatal(err)
	}
	return sim, h, asked
}

func createVault(t *testing.T, h *harness, name string) {
	t.Helper()
	if _, err := h.eng.CreateVault(context.Background(), name, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatalf("create %s: %v", name, err)
	}
}

// The preferred key is the one asked, with its held token; the first key added
// is preferred until another is chosen.
func TestThePreferredKeyIsTheOneAsked(t *testing.T) {
	sim, h, asked := twoKeys(t)
	ctx := context.Background()
	st, _ := h.eng.UnlockSettings(ctx)
	if st.PreferredKey != "fido2" {
		t.Fatalf("preferred %q, want the first key", st.PreferredKey)
	}
	a0, b0 := sim.confirms("a"), sim.confirms("b")
	*asked = nil
	createVault(t, h, "one")
	if sim.confirms("a") <= a0 || sim.confirms("b") != b0 || len(*asked) != 0 {
		t.Fatalf("A asked %d->%d, B asked %d->%d, PINs %v: only A (touch only) should answer", a0, sim.confirms("a"), b0, sim.confirms("b"), *asked)
	}
	if err := h.eng.SetPreferredKey(ctx, "fido2-2"); err != nil {
		t.Fatal(err)
	}
	if st, _ = h.eng.UnlockSettings(ctx); st.PreferredKey != "fido2-2" {
		t.Fatalf("preferred %q after choosing B", st.PreferredKey)
	}
	a1, b1 := sim.confirms("a"), sim.confirms("b")
	createVault(t, h, "two")
	if sim.confirms("b") <= b1 || sim.confirms("a") != a1 {
		t.Fatalf("after choosing B: A %d->%d, B %d->%d, only B should answer", a1, sim.confirms("a"), b1, sim.confirms("b"))
	}
	// Preferred A is cold while B is warm: the preferred key decides, so A's PIN is asked.
	if err := h.eng.SetPreferredKey(ctx, "fido2"); err != nil {
		t.Fatal(err)
	}
	sim.plug("a", false)
	createVault(t, h, "three") // B alone, token held
	sim.plug("a", true)
	*asked = nil
	createVault(t, h, "four")
	if len(*asked) != 1 || (*asked)[0] != "Security key" {
		t.Fatalf("PIN asks %v, want the preferred key A's once", *asked)
	}
}

// A preferred key that is not plugged in does not stop anything: another
// registered key that is plugged in answers, and its PIN window names it.
func TestTheBackupAnswersWhenThePreferredKeyIsMissing(t *testing.T) {
	sim, h, asked := twoKeys(t)
	sim.plug("a", false)
	b0 := sim.confirms("b")
	*asked = nil
	createVault(t, h, "one")
	if sim.confirms("b") <= b0 {
		t.Fatal("the backup key was not asked")
	}
	t.Logf("PIN asks while the preferred key is out: %v", *asked)
	for _, n := range *asked {
		if n != "Security key 2" {
			t.Fatalf("a PIN window named %q, want the backup key", n)
		}
	}
}

// The preferred key cannot be removed while others exist, and the last key
// cannot be removed while security keys are the default.
func TestKeyRemovalGuards(t *testing.T) {
	_, h, _ := twoKeys(t)
	ctx := context.Background()
	if err := h.eng.RemoveUnlockMethod(ctx, "fido2"); !errors.Is(err, vaults.ErrPreferredKey) {
		t.Fatalf("removing the preferred key: %v, want ErrPreferredKey", err)
	}
	if err := h.eng.SetPreferredKey(ctx, "fido2-2"); err != nil {
		t.Fatal(err)
	}
	if err := h.eng.RemoveUnlockMethod(ctx, "fido2"); err != nil {
		t.Fatalf("removing a key that is not preferred: %v", err)
	}
	if st, _ := h.eng.UnlockSettings(ctx); st.PreferredKey != "fido2-2" {
		t.Fatalf("preferred %q after removing the other key", st.PreferredKey)
	}
	if err := h.eng.RemoveUnlockMethod(ctx, "fido2-2"); !errors.Is(err, vaults.ErrLastKeyDefault) {
		t.Fatalf("removing the last key while keys are the default: %v, want ErrLastKeyDefault", err)
	}
}

// No key plugged in when "Security key" is chosen in setup: the flow waits, a
// cancel stores nothing, and plugging the simulator's key in goes on.
func TestSetupWaitsForTheSimulatorsKey(t *testing.T) {
	sim := startSim(t)
	sim.auto("a", true)
	sim.plug("a", false)
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.SecurityKeys = fido2.NewSocketDir(sim.dir)
		cfg.SecurityKeyPIN = func(context.Context, int) (string, error) { return "1234", nil }
	})
	ctx := engine.WithPacing(vaults.WithDeferredSetup(context.Background()))
	waitFor := stepWaiter(t, h, engine.EventUnlockStep)
	if !offersSecurityKey(h) {
		t.Fatal("not offered with no key plugged in")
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
		t.Fatalf("a cancelled wait stored something: %v %v", done, err)
	}
	start()
	waitFor("swap", vaults.StateWait)
	sim.plug("a", true)
	waitFor("register", vaults.StatePace)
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
