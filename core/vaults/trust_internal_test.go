//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/statemac"
)

// asEarlierRelease rewrites the installation as a release wrote it before
// rule records, recorded public keys and method record MACs existed, and
// before the vault MACs named the vault's creation. The state key must be
// in memory.
func (r *rig) asEarlierRelease() {
	r.t.Helper()
	id := r.identity()
	id.RuleMAC = ""
	for i := range id.Methods {
		id.Methods[i].Key.PublicKey = ""
		id.Methods[i].MAC = ""
	}
	if err := storeIdentity(r.root, id); err != nil {
		r.t.Fatal(err)
	}
	names, err := listNames(r.root)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, name := range names {
		v := r.vault(name)
		if v.WindowMAC, err = r.m.keys.Sum(windowLabel(name), earlierWindowData(v)); err != nil {
			r.t.Fatal(err)
		}
		if v.Shells {
			if v.ShellsMAC, err = r.m.keys.Sum(shellsLabel(name), earlierShellsData(v)); err != nil {
				r.t.Fatal(err)
			}
		}
		if err := storeVault(r.root, v); err != nil {
			r.t.Fatal(err)
		}
	}
}

func (r *rig) pinned() bool {
	r.m.mu.Lock()
	defer r.m.mu.Unlock()
	return r.m.rulePin != nil
}

// trust is what the engine does once the person agreed to trust the
// settings as they are.
func (r *rig) trust(vault string) TrustInfo {
	r.t.Helper()
	info, err := r.m.TrustInfo()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.m.ApproveTrust(ctxb, vault, "Trust the vault settings as they are now? Unlock rule: "+info.Rule+".", info); err != nil {
		r.t.Fatalf("trust: %v", err)
	}
	if _, err := r.m.AdoptVaults(); err != nil {
		r.t.Fatalf("seal after trust: %v", err)
	}
	if err := r.m.MarkAdopted(); err != nil {
		r.t.Fatal(err)
	}
	return info
}

// An installation updated from a release that kept no rule record, no
// public keys and the earlier vault MACs still unlocks. It is asked once
// to trust its settings, with the rule named, and until it answers nothing
// is approved and no record is made.
func TestUpdateFromAReleaseWithoutRecordsAsksOnce(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if err := r.m.SetShells(ctxb, "dev", true); err != nil {
		t.Fatal(err)
	}
	made := r.identity().Methods[0].Key.PublicKey
	if made == "" {
		t.Fatal("setup did not record the new key's public key")
	}
	dev := r.mustUnlock("dev")
	r.asEarlierRelease()
	r.m = r.open()

	got, err := r.unlock("dev")
	if err != nil || !bytes.Equal(got, dev) {
		t.Fatalf("unlock after the update: %v", err)
	}
	if r.m.keys.Adopted() {
		t.Fatal("the installation counts as adopted: nothing would ask the person")
	}
	if id := r.identity(); id.RuleMAC != "" || id.Methods[0].Key.PublicKey != "" || r.pinned() {
		t.Fatal("a rule record was made without asking")
	}
	// Shells stay as the earlier release left them while the question is open.
	if on, err := r.m.ShellsAllowed("dev"); err != nil || !on {
		t.Fatalf("shells before the answer: %v %v", on, err)
	}
	// Nothing is approved under settings nobody confirmed.
	if _, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: "Allow api.example.com in dev"}); !errors.Is(err, ErrNeedsTrust) {
		t.Fatalf("approval before the answer: %v", err)
	}
	if _, err := r.m.Create(ctxb, "prod", Options{}); !errors.Is(err, ErrNeedsTrust) {
		t.Fatalf("create before the answer: %v", err)
	}
	if err := r.m.SetUnlockRule(ctxb, "Same rule again", 1, touchIDOnly()); !errors.Is(err, ErrNeedsTrust) {
		t.Fatalf("rule change before the answer: %v", err)
	}
	if _, err := r.m.AdoptVaults(); err == nil {
		t.Fatal("the rule was recorded without the approval that trusts it")
	}

	info, err := r.m.TrustInfo()
	if err != nil || info.Rule != "Touch ID only" || info.FirstRun || info.Held {
		t.Fatalf("trust info: %+v %v", info, err)
	}
	p := r.touch.count()
	r.trust("dev")
	if r.touch.count() != p+1 || !strings.Contains(r.touch.lastReason(), "Unlock rule: Touch ID only") {
		t.Fatalf("the question did not name the rule: %q", r.touch.lastReason())
	}

	id := r.identity()
	if id.RuleMAC == "" || r.m.ruleRecordOf(id) != recordValid {
		t.Fatal("no rule record after the answer")
	}
	if id.Methods[0].Key.PublicKey != made {
		t.Fatalf("recorded public key %q, the key's is %q", id.Methods[0].Key.PublicKey, made)
	}
	if err := r.m.checkRecord(id.Methods[0]); err != nil {
		t.Fatal(err)
	}
	v := r.vault("dev")
	if err := r.m.keys.Check(windowLabel("dev"), windowData(v), v.WindowMAC); err != nil {
		t.Fatalf("window MAC was not made again: %v", err)
	}
	if err := r.m.keys.Check(shellsLabel("dev"), shellsData(v), v.ShellsMAC); err != nil || !v.Shells {
		t.Fatalf("shells MAC was not made again: %v", err)
	}

	// Asked once: a restart finds everything in order.
	r.m = r.open()
	p = r.touch.count()
	r.mustUnlock("dev")
	if !r.m.keys.Adopted() || r.touch.count() != p+1 {
		t.Fatal("asked again after a restart")
	}
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("approval after the answer: %s", got)
	}
	if on, err := r.m.ShellsAllowed("dev"); err != nil || !on {
		t.Fatalf("shells after the answer: %v %v", on, err)
	}
	// The earlier form of a vault MAC no longer counts.
	v = r.vault("dev")
	if v.ShellsMAC, err = r.m.keys.Sum(shellsLabel("dev"), earlierShellsData(v)); err != nil {
		t.Fatal(err)
	}
	if err := storeVault(r.root, v); err != nil {
		t.Fatal(err)
	}
	if on, err := r.m.ShellsAllowed("dev"); on || !statemac.IsRefused(err) {
		t.Fatalf("a shells MAC in the earlier form still counts: %v %v", on, err)
	}
	// A rule change seals to the recorded key.
	r.addKey("k1")
	if err := r.m.SetUnlockRule(ctxb, "Ask for the key too", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
		t.Fatal(err)
	}
}

// lyingStore is a sealer whose stored public keys are not the keys': what
// a key file rewritten by another program looks like.
type lyingStore struct {
	*flakySealer
	stored string
}

func (l lyingStore) StoredPublicKey(context.Context, sealer.KeyRef) (string, error) {
	return l.stored, nil
}

// A record from before public keys were kept gets the key that the
// person's own unlock just used, not the one the key file names.
func TestARecordWithoutAPublicKeyGetsTheOneTheUnlockUsed(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	made := r.identity().Methods[0].Key.PublicKey
	r.asEarlierRelease()

	other, err := r.enc.CreateKey(ctxb, SealerLabel)
	if err != nil {
		t.Fatal(err)
	}
	m, err := Open(Config{Root: r.root, Sealer: lyingStore{r.enc, other.PublicKey}, Approver: bioOK{}})
	if err != nil {
		t.Fatal(err)
	}
	r.m = m
	r.mustUnlock("dev")
	r.trust("dev")
	if got := r.identity().Methods[0].Key.PublicKey; got != made {
		t.Fatalf("recorded %q; the key that unlocked is %q, the store said %q", got, made, other.PublicKey)
	}

	// Only a method nobody used since the app started has its key taken
	// from the store.
	fresh, err := Open(Config{Root: t.TempDir(), Sealer: lyingStore{r.enc, other.PublicKey}, Approver: bioOK{}})
	if err != nil {
		t.Fatal(err)
	}
	id := r.identity()
	id.Methods[0].Key.PublicKey = ""
	fresh.fillKeys(id)
	if id.Methods[0].Key.PublicKey != other.PublicKey {
		t.Fatalf("unused method: %q", id.Methods[0].Key.PublicKey)
	}
}

// An earlier, weaker identity.json that has no rule record, or no adopted
// mark, is not accepted without the person being asked, whether or not the
// install log still exists. The unlock leaves the installation not adopted
// (the caller asks), no record is written, nothing else is approved, and
// what the person would be asked to trust names the weaker rule.
func TestAnEarlierRuleWithoutARecordIsNotAcceptedSilently(t *testing.T) {
	cases := []struct {
		name    string
		strip   func(*identityDisk)
		dropLog bool
	}{
		{"record removed", func(id *identityDisk) { id.RuleMAC = "" }, false},
		{"record removed and install log deleted", func(id *identityDisk) { id.RuleMAC = "" }, true},
		{"adopted mark removed", func(id *identityDisk) { id.StateMark = "" }, false},
		{"adopted mark removed and install log deleted", func(id *identityDisk) { id.StateMark = "" }, true},
		{"record and mark removed, install log deleted", func(id *identityDisk) { id.RuleMAC, id.StateMark = "", "" }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t)
			r.setupV2()
			r.create("dev")
			r.addKey("k1")
			early := r.identity()
			tc.strip(early)
			if err := r.m.SetUnlockRule(ctxb, "Ask for the key too", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
				t.Fatal(err)
			}
			r.mustUnlock("dev")

			// Another program puts the earlier file back while the app is
			// not running.
			if err := storeIdentity(r.root, early); err != nil {
				t.Fatal(err)
			}
			if tc.dropLog {
				if err := os.RemoveAll(filepath.Join(r.root, "audit", installLog)); err != nil {
					t.Fatal(err)
				}
			}
			r.m = r.open()
			if _, err := r.unlock("dev"); err != nil {
				t.Fatalf("unlock: %v", err)
			}
			if r.m.keys.Adopted() {
				t.Fatal("the installation counts as adopted: the earlier rule opened the vault with nobody asked")
			}
			if tc.strip != nil && r.pinned() {
				t.Fatal("the earlier rule is held to as if it had been accepted")
			}
			after := r.identity()
			if after.RuleMAC != early.RuleMAC || after.StateMark != early.StateMark {
				t.Fatal("identity.json was given a record or a mark without asking")
			}
			if _, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: "Open a shell in vault dev"}); !errors.Is(err, ErrNeedsTrust) {
				t.Fatalf("approval under the earlier rule: %v", err)
			}
			info, err := r.m.TrustInfo()
			if err != nil || info.Rule != "Touch ID only" || info.FirstRun {
				t.Fatalf("what would be trusted: %+v %v", info, err)
			}
		})
	}
}

// Setup writes the adopted entry, so the log of a new installation shows
// from its first day that it MACs its files.
func TestSetupRecordsThatTheInstallationIsAdopted(t *testing.T) {
	r := newRig(t)
	if before, err := r.m.AdoptedBefore(); err != nil || before {
		t.Fatalf("before setup: %v %v", before, err)
	}
	r.setupV2()
	if before, err := r.m.AdoptedBefore(); err != nil || !before {
		t.Fatalf("after setup: %v %v", before, err)
	}
	if f := r.lastAudit(statemac.KindAdopted); f["files"] != "new installation" {
		t.Fatalf("entry: %v", f)
	}
}

// The app starts while identity.json is in the format before rules, the
// real file is put back for an unlock, then the earlier-format file again:
// an approval is not handed to Touch ID alone.
func TestAFileInTheFormatBeforeRulesIsNotApprovedByTouchIDAlone(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("k1")
	if err := r.m.SetUnlockRule(ctxb, "Ask for the key too", 2, [][]string{{MethodTouchID}, {"k1"}}); err != nil {
		t.Fatal(err)
	}
	real := r.identity()
	other := &identityDisk{Version: fileVersion, Created: real.Created,
		Sealer: keyRefDisk{ID: "nobody", Label: "nobody"}, Master: []byte("not a wrapped key at all........"), Recovery: real.Recovery}

	if err := storeIdentity(r.root, other); err != nil {
		t.Fatal(err)
	}
	r.m = r.open()
	if err := storeIdentity(r.root, real); err != nil {
		t.Fatal(err)
	}
	r.mustUnlock("dev")
	if !r.m.ruledSeen.Load() {
		t.Fatal("an unlock under the rule format did not latch it")
	}
	if err := storeIdentity(r.root, other); err != nil {
		t.Fatal(err)
	}
	if got := approve(t, r.m, "dev", "Open a shell in vault dev from a terminal"); got != biometric.Unavailable {
		t.Fatalf("approval with the earlier-format file: %s", got)
	}
	// Without the latch the state key in memory is enough: the file must
	// open that key, and this one opens nothing.
	r.m.ruledSeen.Store(false)
	res, err := r.m.Approver().Approve(ctxb, biometric.Request{Vault: "dev", Reason: "Open a shell in vault dev from a terminal"})
	if res == biometric.Approved {
		t.Fatalf("approved by Touch ID alone (%v)", err)
	}
}

// The first approval since the app started is not allowed to decide the
// state key with a master key that opens none of the vaults on disk.
func TestAnApprovalDoesNotKeepAKeyThatOpensNoVault(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	real := identityBytes(t, r.root)
	r.m = r.open()
	r.forgeIdentity()

	if err := r.m.approve(ctxb, "dev", "Allow shells in vault dev"); !errors.Is(err, statemac.ErrOtherKey) {
		t.Fatalf("approval with a swapped identity.json: %v", err)
	}
	if r.m.keys.HasKey() {
		t.Fatal("a state key that opens nothing was kept")
	}
	if err := r.m.ApproveWithMaster(ctxb, "Trust the files"); !errors.Is(err, statemac.ErrOtherKey) || r.m.keys.HasKey() {
		t.Fatalf("trusting with a swapped identity.json: %v", err)
	}
	if !strings.Contains(errOtherKey.Error(), "Quit and reopen") {
		t.Fatal("the error does not say how to get out")
	}
	// The real file back: nothing is stuck.
	r.write("identity.json", real)
	r.mustUnlock("dev")
	if got := approve(t, r.m, "dev", "Allow api.example.com in dev"); got != biometric.Approved {
		t.Fatalf("approval with the real identity.json back: %s", got)
	}
}

// Shells being on and a long window, as MACed for a vault that was
// destroyed, do not fit a new vault of the same name.
func TestSettingsOfADestroyedVaultDoNotFitANewOneOfTheSameName(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	if err := r.m.SetShells(ctxb, "dev", true); err != nil {
		t.Fatal(err)
	}
	long := 2 * time.Hour
	if err := r.m.Configure(ctxb, "dev", ConfigureOpts{UnlockFor: &long}); err != nil {
		t.Fatal(err)
	}
	old := r.vault("dev")
	if err := r.m.Destroy(ctxb, "dev", "Destroy vault dev"); err != nil {
		t.Fatal(err)
	}
	r.create("dev")

	fresh := r.vault("dev")
	r.editVault("dev", map[string]any{"shells": true, "shellsMac": old.ShellsMAC})
	if on, err := r.m.ShellsAllowed("dev"); on || !statemac.IsRefused(err) {
		t.Fatalf("shells of the destroyed vault count for the new one: %v %v", on, err)
	}
	r.editVault("dev", map[string]any{"shells": false, "shellsMac": "", "unlockFor": old.UnlockFor.String(), "windowMac": old.WindowMAC})
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("the destroyed vault's window counts for the new one: %v", err)
	}
	r.editVault("dev", map[string]any{"unlockFor": fresh.UnlockFor.String(), "windowMac": fresh.WindowMAC})
	r.mustUnlock("dev")
}

// A setup that finds an installation in place when it comes to write
// keeps nothing: no state key, and the keyring's adopted flag as it was.
func TestSetupThatFindsAnInstallationLeavesTheKeyringAlone(t *testing.T) {
	other := newRig(t)
	other.setupV2()
	existing := identityBytes(t, other.root)

	r := newRig(t)
	ctx := WithDeferredSetup(ctxb)
	if err := r.m.BeginSetup(ctx, func(string) error { return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := r.m.FinishSetup(ctx, MethodTouchID); err != nil {
		t.Fatal(err)
	}
	r.m.keys.SetAdopted(true)
	took := false
	r.m.keys.OnKey(func() { took = true })
	r.write("identity.json", existing) // appears while the wizard is open
	if err := r.m.CommitSetup(ctxb); !errors.Is(err, ErrExists) {
		t.Fatalf("commit over an installation: %v", err)
	}
	if took {
		t.Fatal("setup took the state key before it looked for an installation")
	}
	if r.m.keys.HasKey() {
		t.Fatal("setup kept a state key for an installation it did not write")
	}
	if !r.m.keys.Adopted() {
		t.Fatal("a failed setup made the installation count as not adopted")
	}
}

// A setup that fails after it took the state key gives the key back and
// leaves the adopted flag as it was.
func TestSetupRollbackKeepsTheAdoptedFlag(t *testing.T) {
	r := newRig(t)
	ctx := WithDeferredSetup(ctxb)
	if err := r.m.BeginSetup(ctx, func(string) error { return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := r.m.FinishSetup(ctx, MethodTouchID); err != nil {
		t.Fatal(err)
	}
	r.m.keys.SetAdopted(true)
	// The install log cannot be opened (a file is in its place): the write
	// of the installation fails after the state key was taken.
	r.write(filepath.Join("audit", installLog), []byte("not a folder"))
	if err := r.m.CommitSetup(ctxb); err == nil {
		t.Fatal("setup went on without its audit entries")
	}
	if id, _ := loadIdentity(r.root); id != nil {
		t.Fatal("an installation was left behind")
	}
	if r.m.keys.HasKey() {
		t.Fatal("the failed setup's state key was kept")
	}
	if !r.m.keys.Adopted() {
		t.Fatal("the rollback cleared the adopted flag")
	}
}

// Nothing is sealed for a registered method whose record is not the one
// this app wrote: another program that rewrote the record of a method
// waiting to be added would otherwise be handed the master key.
func TestNothingIsSealedForAMethodRecordChangedOutsideTheApp(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("k1")
	r.mustUnlock("dev")

	r.keys.add("evil") // the other program's own key
	id := r.identity()
	for i := range id.Methods {
		if id.Methods[i].ID == "k1" {
			id.Methods[i].Key.ID = "evil"
		}
	}
	if err := storeIdentity(r.root, id); err != nil {
		t.Fatal(err)
	}
	before := identityBytes(t, r.root)
	if err := r.m.AddToRule(ctxb, "Add the key", "k1"); err == nil {
		t.Fatal("the master key was sealed for a record another program rewrote")
	}
	if err := r.m.SetUnlockRule(ctxb, "Either one", 1, [][]string{{MethodTouchID, "k1"}}); err == nil {
		t.Fatal("the rule editor sealed for a record another program rewrote")
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, [][]string{{MethodTouchID, "k1"}}); err == nil {
		t.Fatal("a reset with the recovery code sealed for a record another program rewrote")
	}
	if !bytes.Equal(identityBytes(t, r.root), before) {
		t.Fatal("identity.json was written")
	}

	// A record that never had a MAC is no better.
	r.keys.add("k2")
	id = r.identity()
	id.Methods = append(id.Methods, MethodRecord{ID: "k2", Kind: "testkey", Key: keyRefDisk{ID: "k2", Label: "k2"}})
	if err := storeIdentity(r.root, id); err != nil {
		t.Fatal(err)
	}
	if err := r.m.AddToRule(ctxb, "Add the key", "k2"); err == nil {
		t.Fatal("the master key was sealed for a record the app never wrote")
	}
	// Trusting the files does not vouch for it either: the rule has its
	// record, so no method record is from before records existed.
	r.trust("")
	if err := r.m.AddToRule(ctxb, "Add the key", "k2"); err == nil {
		t.Fatal("trusting the files vouched for a record the app never wrote")
	}
}

// The public key a method's shares are sealed to is covered by the rule
// record: one changed in identity.json is refused, while the app runs and
// after a restart.
func TestThePublicKeyAMethodSealsToIsPartOfTheRuleRecord(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.mustUnlock("dev")
	other, err := r.enc.CreateKey(ctxb, SealerLabel)
	if err != nil {
		t.Fatal(err)
	}
	id := r.identity()
	if id.Methods[0].Key.PublicKey == "" || id.Methods[0].Key.PublicKey == other.PublicKey {
		t.Fatalf("recorded key %q", id.Methods[0].Key.PublicKey)
	}
	id.Methods[0].Key.PublicKey = other.PublicKey
	if err := storeIdentity(r.root, id); err != nil {
		t.Fatal(err)
	}
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("unlock with another public key in the record: %v", err)
	}
	r.m = r.open()
	if _, err := r.unlock("dev"); !statemac.IsRefused(err) {
		t.Fatalf("the same after a restart: %v", err)
	}
}

// Sealing for Touch ID goes to the recorded public key or nowhere.
func TestSealingNeedsTheRecordedPublicKey(t *testing.T) {
	enc := sealfake.New(&touchSwitch{ok: true})
	ref, err := enc.CreateKey(ctxb, SealerLabel)
	if err != nil {
		t.Fatal(err)
	}
	other, err := enc.CreateKey(ctxb, SealerLabel)
	if err != nil {
		t.Fatal(err)
	}
	meth := touchID{s: enc}
	share := bytes.Repeat([]byte{7}, keyLen)
	rec := MethodRecord{ID: MethodTouchID, Kind: MethodTouchID, Key: keyRefDisk{ID: ref.ID, Label: ref.Label}}
	if _, err := meth.Wrap(ctxb, rec, share); !errors.Is(err, errNoRecordedKey) {
		t.Fatalf("sealed without a recorded key: %v", err)
	}
	rec.Key.PublicKey = other.PublicKey
	if _, err := meth.Wrap(ctxb, rec, share); !errors.Is(err, sealer.ErrKeyMismatch) {
		t.Fatalf("sealed although the stored key is another one: %v", err)
	}
	rec.Key = refDisk(ref)
	if _, err := meth.Wrap(ctxb, rec, share); err != nil {
		t.Fatal(err)
	}
}

// A method that is registered but not in the rule has its record MACed
// with the state key. When the key is not in memory the unlock rule is
// asked for it first, and nothing is registered when that is declined.
func TestARegisteredMethodIsMACedAndAsksForTheStateKeyFirst(t *testing.T) {
	k := newKeyRig(t)
	k.setupV2()
	k.create("dev")
	k.reopen(true) // no state key in memory

	p := k.touch.count()
	k.enrol("keyA", k.a)
	if k.touch.count() != p+1 {
		t.Fatalf("%d prompts for the state key, want 1", k.touch.count()-p)
	}
	rec, ok := findMethod(k.identity().Methods, "keyA")
	if !ok || rec.MAC == "" || k.m.checkRecord(rec) != nil {
		t.Fatalf("the registered key's record is not MACed: %+v", rec)
	}

	k.reopen(true)
	k.touch.set(false)
	k.a.Plugged = false
	if err := k.m.EnrollSecurityKey(ctxb, "keyB", "spare"); err == nil {
		t.Fatal("a key was registered without the state key")
	}
	if _, ok := findMethod(k.identity().Methods, "keyB"); ok {
		t.Fatal("a record was written without its MAC")
	}
}
