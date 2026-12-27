//go:build fakes

package vaults

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/statemac"
)

// forgeIdentity replaces identity.json with one the app never wrote: a
// master key of its own behind a new key of its own, with a rule and a
// check that agree with each other. It returns that master key.
func (r *rig) forgeIdentity() []byte {
	r.t.Helper()
	master, err := randomKey()
	if err != nil {
		r.t.Fatal(err)
	}
	ref, err := r.enc.CreateKey(ctxb, SealerLabel)
	if err != nil {
		r.t.Fatal(err)
	}
	_, rec, err := sealRecovery(r.m.now(), master)
	if err != nil {
		r.t.Fatal(err)
	}
	base := identityDisk{Created: r.m.now(), Recovery: rec, StateMark: r.identity().StateMark}
	id, err := r.m.ruleIdentity(ctxb, base,
		[]MethodRecord{{ID: MethodTouchID, Kind: MethodTouchID, Key: refDisk(ref)}},
		master, 1, touchIDOnly())
	if err != nil {
		r.t.Fatal(err)
	}
	if err := storeIdentity(r.root, id); err != nil {
		r.t.Fatal(err)
	}
	return master
}

func (r *rig) write(rel string, data []byte) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.root, rel), data, 0o600); err != nil {
		r.t.Fatal(err)
	}
}

// editVault changes vault.json as another program would: the fields given,
// nothing else, MACs left as they were.
func (r *rig) editVault(name string, set map[string]any) {
	r.t.Helper()
	rel := "vaults/" + name + "/vault.json"
	var doc map[string]any
	if err := json.Unmarshal(r.read(rel), &doc); err != nil {
		r.t.Fatal(err)
	}
	for k, v := range set {
		doc[k] = v
	}
	out, err := json.Marshal(doc)
	if err != nil {
		r.t.Fatal(err)
	}
	r.write(rel, out)
}

func (r *rig) vault(name string) storedVault {
	r.t.Helper()
	v, err := loadVault(r.root, name)
	if err != nil {
		r.t.Fatal(err)
	}
	return v
}

func (r *rig) refusedApprovals() int {
	r.t.Helper()
	n := 0
	for _, k := range r.auditKinds() {
		if k == AuditApprovalRefused {
			n++
		}
	}
	return n
}

// An identity.json written by another program, with keys of its own that
// answer without the person, meets its own rule. With the state key in
// memory it approves nothing: the key it opens is not the one in use.
func TestApproveRefusesAnIdentityThatOpensAnotherKey(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	real := identityBytes(t, r.root)

	r.forgeIdentity()
	refused := r.refusedApprovals()
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Unavailable {
		t.Fatalf("approval with a swapped identity.json: %s", got)
	}
	if f := r.lastAudit(AuditApprovalRefused); r.refusedApprovals() != refused+1 || f["result"] != "other-key" || f["vault"] != "dev" {
		t.Fatalf("the refusal was not audited: %v", f)
	}
	if err := r.m.approve(ctxb, "dev", "Keep dev open"); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("manager approval with a swapped identity.json: %v", err)
	}
	// The approval that trusts files as they are does not take it either:
	// its rule is not the one this app holds identity.json to.
	p := r.touch.count()
	if err := r.m.ApproveWithMaster(ctxb, "Trust the files"); !errors.Is(err, errRuleNotHeld) || r.touch.count() != p {
		t.Fatalf("trusting with a swapped identity.json: %v", err)
	}
	if err := r.m.VerifyVault("dev"); err != nil {
		t.Fatalf("the state key changed: %v", err)
	}

	r.write("identity.json", real)
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("approval with the real identity.json back: %s", got)
	}
}

// Every path that opens the master key and then writes with it stops when
// the key is not the one in use, and writes nothing.
func TestChangesRefuseAnIdentityThatOpensAnotherKey(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.forgeIdentity()
	forged := identityBytes(t, r.root)

	if _, err := r.m.Create(ctxb, "prod", Options{}); !errors.Is(err, statemac.ErrOtherKey) {
		t.Fatalf("create: %v", err)
	}
	if _, err := loadVault(r.root, "prod"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a vault was created under the other key: %v", err)
	}
	if err := r.m.SetUnlockRule(ctxb, "Change the rule", 1, touchIDOnly()); !errors.Is(err, statemac.ErrOtherKey) {
		t.Fatalf("unlock rule: %v", err)
	}
	show := func(string) error { return nil }
	if err := r.m.NewRecoveryCode(ctxb, "New recovery code", show, show); !errors.Is(err, statemac.ErrOtherKey) {
		t.Fatalf("new recovery code: %v", err)
	}
	if string(identityBytes(t, r.root)) != string(forged) {
		t.Fatal("identity.json was written")
	}
	if f := r.lastAudit(AuditApprovalRefused); f["result"] != "other-key" {
		t.Fatalf("audit %v", f)
	}
}

// Unlock with a swapped identity.json, and a vault.json whose disk key was
// sealed to match it, opens nothing and leaves the state key alone.
func TestUnlockRefusesAnIdentityThatOpensAnotherKey(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	real, realVault := identityBytes(t, r.root), r.read("vaults/dev/vault.json")

	master := r.forgeIdentity()
	sealed, err := newSealedDisk(master, "dev")
	if err != nil {
		t.Fatal(err)
	}
	r.editVault("dev", map[string]any{"diskKey": sealed})

	if _, err := r.unlock("dev"); !errors.Is(err, statemac.ErrOtherKey) {
		t.Fatalf("unlock with a swapped identity.json: %v", err)
	}
	if l, _ := r.m.List(); len(l) != 1 || l[0].State != StateLocked {
		t.Fatalf("the vault is not locked: %+v", l)
	}
	l, _ := r.m.Log("dev")
	es, err := l.Query(audit.Filter{Kind: AuditApprovalRefused}, 1)
	if err != nil || len(es) != 1 || es[0].Fields["action"] != "unlock" || es[0].Fields["result"] != "other-key" {
		t.Fatalf("audit %v (%v)", es, err)
	}

	r.write("identity.json", real)
	r.write("vaults/dev/vault.json", realVault)
	r.mustUnlock("dev")
}

// A master key that does not open the vault's disk key is never kept as
// the state key, also when it is the first one since the app started.
func TestUnlockKeepsNoStateKeyFromAKeyThatOpensNothing(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.forgeIdentity()

	r.m = r.open()
	if _, err := r.unlock("dev"); !errors.Is(err, ErrSealed) {
		t.Fatalf("unlock: %v", err)
	}
	if r.m.keys.HasKey() {
		t.Fatal("a master key that opened nothing became the state key")
	}
}

// Setup never replaces a state key in memory: an installation whose
// identity.json was removed by another program is not followed by a new
// one whose key would check that program's files.
func TestSetupDoesNotReplaceTheStateKey(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if err := os.Remove(filepath.Join(r.root, "identity.json")); err != nil {
		t.Fatal(err)
	}
	err := r.m.Setup(ctxb, func(string) error { return nil }, func(string) error { return nil })
	if err == nil {
		t.Fatal("setup replaced a running installation")
	}
	if _, serr := os.Stat(filepath.Join(r.root, "identity.json")); !os.IsNotExist(serr) {
		t.Fatalf("identity.json was written: %v", serr)
	}
	if err := r.m.VerifyVault("dev"); err != nil {
		t.Fatalf("the state key changed: %v", err)
	}
}

// --- vault.json: one approval, one setting -------------------------------

// Shells switched on in the file by another program are not made to count
// by approving a new unlock window, whether the state key was in memory
// before the approval or the approval loaded it.
func TestConfigureDoesNotMakeForgedShellsCount(t *testing.T) {
	for _, restart := range []bool{false, true} {
		r := newRig(t)
		r.setupV2()
		r.create("dev")
		r.editVault("dev", map[string]any{"shells": true})
		if restart {
			r.m = r.open()
		}
		d := 5 * time.Minute
		err := r.m.Configure(ctxb, "dev", ConfigureOpts{UnlockFor: &d})
		if !statemac.IsRefused(err) {
			t.Fatalf("restart=%v: configure with forged shells: %v", restart, err)
		}
		if on, err := r.m.ShellsAllowed("dev"); on || !statemac.IsRefused(err) {
			t.Fatalf("restart=%v: forged shells count: %v %v", restart, on, err)
		}
		if v := r.vault("dev"); v.ShellsMAC != "" || v.UnlockFor != DefaultUnlockFor {
			t.Fatalf("restart=%v: the file was written: %+v", restart, v)
		}
	}
}

// A longer window written by another program is not made to count by
// approving shells.
func TestSetShellsDoesNotMakeAForgedWindowCount(t *testing.T) {
	for _, restart := range []bool{false, true} {
		r := newRig(t)
		r.setupV2()
		r.create("dev")
		mac := r.vault("dev").WindowMAC
		r.editVault("dev", map[string]any{"unlockFor": (2 * time.Hour).String()})
		if restart {
			r.m = r.open()
		}
		if err := r.m.SetShells(ctxb, "dev", true); !statemac.IsRefused(err) {
			t.Fatalf("restart=%v: shells with a forged window: %v", restart, err)
		}
		if v := r.vault("dev"); v.WindowMAC != mac || v.Shells {
			t.Fatalf("restart=%v: the file was written: %+v", restart, v)
		}
		if err := r.m.VerifyVault("dev"); !statemac.IsRefused(err) {
			t.Fatalf("restart=%v: the forged window counts: %v", restart, err)
		}
	}
}

// Each approval seals only the setting it named, and leaves the other one
// working.
func TestWindowAndShellsAreSealedApart(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if err := r.m.SetShells(ctxb, "dev", true); err != nil {
		t.Fatal(err)
	}
	before := r.vault("dev")
	d := 5 * time.Minute
	if err := r.m.Configure(ctxb, "dev", ConfigureOpts{UnlockFor: &d}); err != nil {
		t.Fatal(err)
	}
	after := r.vault("dev")
	if after.ShellsMAC != before.ShellsMAC || after.WindowMAC == before.WindowMAC || after.UnlockFor != d {
		t.Fatalf("a window change: before %+v after %+v", before, after)
	}
	if on, err := r.m.ShellsAllowed("dev"); !on || err != nil {
		t.Fatalf("shells after a window change: %v %v", on, err)
	}
	if err := r.m.SetShells(ctxb, "dev", false); err != nil {
		t.Fatal(err)
	}
	if err := r.m.SetShells(ctxb, "dev", true); err != nil {
		t.Fatal(err)
	}
	if v := r.vault("dev"); v.WindowMAC != after.WindowMAC {
		t.Fatal("switching shells sealed the window again")
	}
	if err := r.m.VerifyVault("dev"); err != nil {
		t.Fatal(err)
	}
}

// A change that needs no approval (the name, memory, CPUs) never seals:
// a window that was different when the file was first read is neither
// written back nor given a MAC.
func TestConfigureWithoutApprovalNeverSeals(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	real := r.read("vaults/dev/vault.json")
	mac := r.vault("dev").WindowMAC
	r.editVault("dev", map[string]any{"unlockFor": (2 * time.Hour).String()})
	r.m.testConfigureRead = func() { r.write("vaults/dev/vault.json", real) }

	p := r.touch.count()
	label, mem := "Development", 1024
	if err := r.m.Configure(ctxb, "dev", ConfigureOpts{Label: &label, MemoryMB: &mem}); err != nil {
		t.Fatal(err)
	}
	v := r.vault("dev")
	if v.UnlockFor != DefaultUnlockFor || v.WindowMAC != mac {
		t.Fatalf("the window was written without an approval: %s", v.UnlockFor)
	}
	if v.Label != label || v.MemoryMB != mem || r.touch.count() != p {
		t.Fatalf("label %q memory %d prompts %d", v.Label, v.MemoryMB, r.touch.count()-p)
	}
}

// --- keep open ------------------------------------------------------------

// Keeping a vault open for its own window takes the window from the
// checked file: a longer one written by another program is refused before
// anything is asked.
func TestKeepOpenChecksTheStoredWindow(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if _, err := r.m.Unlock(ctxb, "dev", "unlock dev", time.Minute); err != nil {
		t.Fatal(err)
	}
	r.editVault("dev", map[string]any{"unlockFor": (2 * time.Hour).String()})
	p := r.touch.count()
	if err := r.m.KeepOpen(ctxb, "dev", 0); !statemac.IsRefused(err) {
		t.Fatalf("keep open with a forged window: %v", err)
	}
	if r.touch.count() != p {
		t.Fatal("a forged window was put in front of the person")
	}
	l, _ := r.m.List()
	if left := l[0].OpenUntil.Sub(r.m.now()); l[0].State != StateOpen || left > time.Minute {
		t.Fatalf("the window moved: %s left", left)
	}
}

// The file is read again after the approval: a window changed while the
// prompt was up is not used, and a vault locked meanwhile stays locked.
func TestKeepOpenLooksAgainAfterTheApproval(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if _, err := r.m.Unlock(ctxb, "dev", "unlock dev", time.Minute); err != nil {
		t.Fatal(err)
	}
	r.enc.onUnwrap = func() { r.editVault("dev", map[string]any{"unlockFor": (2 * time.Hour).String()}) }
	if err := r.m.KeepOpen(ctxb, "dev", 0); !statemac.IsRefused(err) {
		t.Fatalf("window forged during the prompt: %v", err)
	}
	r.enc.onUnwrap = func() { _ = r.m.Lock("dev") }
	if err := r.m.KeepOpen(ctxb, "dev", 5*time.Minute); !errors.Is(err, ErrLocked) {
		t.Fatalf("locked during the prompt: %v", err)
	}
	r.enc.onUnwrap = nil
}

// --- the rule record -------------------------------------------------------

// An earlier identity.json put back after the rule was made stricter is
// refused once the state key is in memory: it opens no vault and approves
// nothing, until the person trusts the files as they are.
func TestAnEarlierRuleIsRefused(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("k1")
	earlier := identityBytes(t, r.root)
	if err := r.m.SetUnlockRule(ctxb, "Ask for the key too", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
		t.Fatal(err)
	}
	r.mustUnlock("dev")
	stricter := identityBytes(t, r.root)

	r.write("identity.json", earlier)
	prompts := r.keys.prompts
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("unlock under the earlier rule: %v", err)
	}
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Unavailable {
		t.Fatalf("approval under the earlier rule: %s", got)
	}
	if _, err := r.m.Create(ctxb, "prod", Options{}); !statemac.IsRefused(err) {
		t.Fatalf("create under the earlier rule: %v", err)
	}
	if r.keys.prompts != prompts {
		t.Fatal("the key was asked: the earlier rule does not name it")
	}
	if got := r.m.keys.Refused(); len(got) != 1 || got[0] != ruleFile {
		t.Fatalf("refused files %v", got)
	}
	// Nothing that writes identity.json without an approval of its rule
	// makes the earlier rule count: not a rename, not sealing the files.
	if err := r.m.RenameMethod(ctxb, "k1", "Blue key"); err == nil {
		t.Fatal("a rename wrote the earlier rule back")
	}
	if _, err := r.m.AdoptVaults(); err == nil {
		t.Fatal("the earlier rule was sealed without an approval")
	}
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("unlock under the earlier rule, after the writes: %v", err)
	}

	// The stricter rule back: everything works again.
	r.write("identity.json", stricter)
	r.mustUnlock("dev")
	if got := r.m.keys.Refused(); len(got) != 0 {
		t.Fatalf("still refused: %v", got)
	}

	// Trusting the files as they are (Trust changed files) does not make
	// the earlier rule count either while the app runs: the approval would
	// be given under the very rule in question. Nobody is asked.
	r.write("identity.json", earlier)
	touches := r.touch.count()
	if err := r.m.ApproveWithMaster(ctxb, "Trust the files"); !errors.Is(err, errRuleNotHeld) {
		t.Fatalf("trusting the earlier rule: %v", err)
	}
	info, err := r.m.TrustInfo()
	if err != nil || !info.Held || info.Rule != "Touch ID only" {
		t.Fatalf("trust info: %+v %v", info, err)
	}
	if err := r.m.ApproveTrust(ctxb, "", "Trust the files. Unlock rule: "+info.Rule, info); !errors.Is(err, errRuleNotHeld) {
		t.Fatalf("trusting the earlier rule: %v", err)
	}
	if r.touch.count() != touches {
		t.Fatal("a prompt was shown for a rule that cannot be trusted here")
	}
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("unlock under the earlier rule, after trusting was refused: %v", err)
	}
	// The stricter rule can be trusted: it is the one in use.
	r.write("identity.json", stricter)
	if info, err = r.m.TrustInfo(); err != nil || info.Rule != "Touch ID and testkey" {
		t.Fatalf("trust info: %+v %v", info, err)
	}
}

// The record covers what opens the master key and nothing else: a new
// name, a registered method that is not in the rule and the default
// method change without the state key and stay accepted.
func TestTheRuleRecordLeavesNamesAndPreferencesFree(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("k1") // registered, not in the rule
	if err := r.m.SetUnlockRule(ctxb, "Either one", 1, [][]string{{MethodTouchID, "k1"}}); err != nil {
		t.Fatal(err)
	}
	r.m = r.open() // no state key in memory
	if err := r.m.RenameMethod(ctxb, "k1", "Blue key"); err != nil {
		t.Fatal(err)
	}
	r.addKey("k2")
	r.mustUnlock("dev")
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("approval: %s", got)
	}
}

// An installation with no vault yet and no rule record (made before
// records existed) gets one at its first approval. Once it has vaults, an
// identity.json without a record never gets one without the person being
// asked: the rule is not accepted, and no record is written.
func TestTheFirstRuleRecordIsMadeOnce(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	if r.identity().RuleMAC == "" {
		t.Fatal("no rule record after the first approval")
	}
	n := 0
	for _, k := range r.auditKinds() {
		if k == AuditUnlockRuleRecorded {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d %s entries", n, AuditUnlockRuleRecorded)
	}

	id := r.identity()
	id.RuleMAC = ""
	if err := storeIdentity(r.root, id); err != nil {
		t.Fatal(err)
	}
	// The rule is the one this app accepted: it still opens.
	r.mustUnlock("dev")
	// A newly started app goes by the file: there are vaults now, so the
	// unlock leaves the installation waiting for the person's answer.
	r.m = r.open()
	if _, err := r.unlock("dev"); err != nil {
		t.Fatalf("unlock with the record removed: %v", err)
	}
	if r.m.keys.Adopted() {
		t.Fatal("an installation without a rule record counts as adopted")
	}
	if r.identity().RuleMAC != "" {
		t.Fatal("a second first record was made")
	}
}

// Every way the app writes the rule keeps its record current: after each,
// a restart and an unlock find nothing to refuse.
func TestRuleWritesKeepTheRecord(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	check := func(step string) {
		t.Helper()
		r.m = r.open() // a restart: only the file's record counts
		if _, err := r.unlock("dev"); err != nil {
			t.Fatalf("after %s: %v", step, err)
		}
		// (An approval is not asked here: the test key cannot show what it
		// approves, so a rule that needs it approves nothing.)
	}
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatal(err)
	}
	check("the move to the rule format")
	r.addKey("k1")
	if err := r.m.AddToRule(ctxb, "Add the key", "k1"); err != nil {
		t.Fatal(err)
	}
	check("adding a method")
	if err := r.m.RemoveFromRule(ctxb, "Remove the key", "k1"); err != nil {
		t.Fatal(err)
	}
	check("removing a method")
	if err := r.m.SetUnlockRule(ctxb, "Both", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
		t.Fatal(err)
	}
	check("a new rule")
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, touchIDOnly()); err != nil {
		t.Fatal(err)
	}
	check("a rule reset with the recovery code")
	if err := r.m.Recover(ctxb, r.code, MethodTouchID); err != nil {
		t.Fatal(err)
	}
	check("recovery")
}

// The recovery code replaces the rule, so it is the way out when the rule
// in identity.json is refused.
func TestRecoveryReplacesARefusedRule(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("k1")
	earlier := identityBytes(t, r.root)
	if err := r.m.SetUnlockRule(ctxb, "Ask for the key too", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
		t.Fatal(err)
	}
	r.write("identity.json", earlier)
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("unlock under the earlier rule: %v", err)
	}
	if err := r.m.Recover(ctxb, r.code, MethodTouchID); err != nil {
		t.Fatal(err)
	}
	r.mustUnlock("dev")
}
