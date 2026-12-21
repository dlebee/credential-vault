//go:build fakes

package vaults

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// --- doubles -------------------------------------------------------------

// touchSwitch answers Touch ID prompts from one switch and counts them.
type touchSwitch struct {
	mu      sync.Mutex
	ok      bool
	prompts int
	reasons []string
}

func (a *touchSwitch) Approve(_ context.Context, req sealer.Request) (sealer.Result, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prompts++
	a.reasons = append(a.reasons, req.Reason)
	if a.ok {
		return sealer.Result{Decision: sealer.Approved}, nil
	}
	return sealer.Result{Decision: sealer.Cancelled}, nil
}

func (a *touchSwitch) set(ok bool) { a.mu.Lock(); a.ok = ok; a.mu.Unlock() }
func (a *touchSwitch) count() int  { a.mu.Lock(); defer a.mu.Unlock(); return a.prompts }
func (a *touchSwitch) lastReason() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.reasons) == 0 {
		return ""
	}
	return a.reasons[len(a.reasons)-1]
}

type bioOK struct{}

func (bioOK) Approve(context.Context, biometric.Request) (biometric.Result, error) {
	return biometric.Approved, nil
}

// flakySealer is the fake enclave with a switch that makes CreateKey fail,
// as on a Mac where no Touch ID key can be made.
type flakySealer struct {
	*sealfake.Enclave
	noCreate bool
	// unwrapErr, when set, is what every Unwrap returns: sealer.ErrNoBiometry
	// is a Mac without (usable) Touch ID, sealer.ErrEnclave an enclave fault.
	unwrapErr error
}

func (f *flakySealer) Unwrap(ctx context.Context, key sealer.KeyRef, wrapped []byte, reason string) ([]byte, error) {
	if f.unwrapErr != nil {
		return nil, f.unwrapErr
	}
	return f.Enclave.Unwrap(ctx, key, wrapped, reason)
}

func (f *flakySealer) CreateKey(ctx context.Context, label string) (sealer.KeyRef, error) {
	if f.noCreate {
		return sealer.KeyRef{}, errors.New("no Touch ID on this Mac")
	}
	return f.Enclave.CreateKey(ctx, label)
}

// testKey stands in for a later method (a security key): it seals with a
// key of its own, answers only when present, and can be lost for good.
// Lost and unplugged look the same from outside: Usable stays true for
// both, which is exactly why recovery must not guess.
type testKey struct {
	mu      sync.Mutex
	keys    map[string][]byte
	present map[string]bool
	prompts int
}

func newTestKey() *testKey {
	return &testKey{keys: map[string][]byte{}, present: map[string]bool{}}
}

func (k *testKey) add(id string) {
	b := make([]byte, 32)
	rand.Read(b)
	k.mu.Lock()
	k.keys[id], k.present[id] = b, true
	k.mu.Unlock()
}
func (k *testKey) plug(id string, on bool) { k.mu.Lock(); k.present[id] = on; k.mu.Unlock() }

func (k *testKey) gcm(id string) (cipher.AEAD, error) {
	b, ok := k.keys[id]
	if !ok {
		return nil, sealer.ErrUnknownKey
	}
	c, _ := aes.NewCipher(b)
	return cipher.NewGCM(c)
}

func (*testKey) Kind() string          { return "testkey" }
func (*testKey) Prompt() PromptOptions { return PromptOptions{} }
func (k *testKey) Wrap(_ context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	g, err := k.gcm(rec.Key.ID)
	if err != nil {
		return nil, err
	}
	n := make([]byte, g.NonceSize())
	rand.Read(n)
	return g.Seal(n, n, share, []byte(rec.ID)), nil
}
func (k *testKey) Unwrap(_ context.Context, rec MethodRecord, sealed []byte, _ string) ([]byte, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if !k.present[rec.Key.ID] {
		return nil, sealer.ErrUnknownKey // not plugged in, as the real security key reports it (mapSecurityKeyErr)
	}
	k.prompts++
	g, err := k.gcm(rec.Key.ID)
	if err != nil {
		return nil, err
	}
	return g.Open(nil, sealed[:g.NonceSize()], sealed[g.NonceSize():], []byte(rec.ID))
}
func (*testKey) Usable(context.Context, MethodRecord) bool  { return true }
func (*testKey) Forget(context.Context, MethodRecord) error { return nil }

// --- fixture -------------------------------------------------------------

type rig struct {
	t     *testing.T
	root  string
	touch *touchSwitch
	enc   *flakySealer
	keys  *testKey
	m     *Manager
	code  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, root: t.TempDir(), touch: &touchSwitch{ok: true}, keys: newTestKey()}
	r.enc = &flakySealer{Enclave: sealfake.New(r.touch)}
	r.m = r.open()
	return r
}

// open is a fresh manager on the same files and keys, like an app restart.
func (r *rig) open() *Manager {
	r.t.Helper()
	m, err := Open(Config{Root: r.root, Sealer: r.enc, Approver: bioOK{}})
	if err != nil {
		r.t.Fatal(err)
	}
	m.testMethods = map[string]Method{"testkey": r.keys}
	return m
}

// setupV1 writes a version-1 installation exactly as the app did before
// unlock rules: the Touch ID key wraps the master key.
func (r *rig) setupV1() {
	r.t.Helper()
	ctx := context.Background()
	master, _ := randomKey()
	ref, err := r.enc.CreateKey(ctx, SealerLabel)
	if err != nil {
		r.t.Fatal(err)
	}
	wrapped, err := r.enc.Wrap(ctx, ref, master)
	if err != nil {
		r.t.Fatal(err)
	}
	code, rec, err := sealRecovery(r.m.now(), master)
	if err != nil {
		r.t.Fatal(err)
	}
	if err := r.m.keys.SetMaster(master); err != nil {
		r.t.Fatal(err)
	}
	mark, _ := r.m.keys.AdoptedMark()
	id := &identityDisk{Version: fileVersion, Created: r.m.now(), Sealer: keyRefDisk{ID: ref.ID, Label: ref.Label},
		Master: wrapped, Recovery: rec, StateMark: mark}
	if err := storeIdentity(r.root, id); err != nil {
		r.t.Fatal(err)
	}
	r.m.keys.SetAdopted(true)
	r.code = code
}

func (r *rig) setupV2() {
	r.t.Helper()
	err := r.m.Setup(context.Background(), func(c string) error { r.code = c; return nil }, func(string) error { return nil })
	if err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) create(names ...string) {
	r.t.Helper()
	for _, n := range names {
		if _, err := r.m.Create(context.Background(), n, Options{}); err != nil {
			r.t.Fatalf("create %s: %v", n, err)
		}
	}
}

func (r *rig) unlock(name string) ([]byte, error) {
	k, err := r.m.Unlock(context.Background(), name, "unlock "+name, time.Minute)
	if err == nil {
		_ = r.m.Lock(name)
	}
	return k, err
}

func (r *rig) mustUnlock(name string) []byte {
	r.t.Helper()
	k, err := r.unlock(name)
	if err != nil {
		r.t.Fatalf("unlock %s: %v", name, err)
	}
	return k
}

func (r *rig) read(rel string) []byte {
	r.t.Helper()
	b, err := os.ReadFile(filepath.Join(r.root, rel))
	if err != nil {
		r.t.Fatal(err)
	}
	return b
}

func (r *rig) identity() *identityDisk {
	r.t.Helper()
	id, err := loadIdentity(r.root)
	if err != nil {
		r.t.Fatal(err)
	}
	return id
}

// addKey registers a test security key (what a later PR's enrolment does).
func (r *rig) addKey(id string) {
	r.t.Helper()
	r.keys.add(id)
	cur := r.identity()
	cur.Methods = append(cur.Methods, MethodRecord{ID: id, Kind: "testkey", Key: keyRefDisk{ID: id, Label: id}})
	if err := storeIdentity(r.root, cur); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) auditKinds() []string {
	r.t.Helper()
	l, err := r.m.Log(installLog)
	if err != nil {
		r.t.Fatal(err)
	}
	es, err := l.Query(audit.Filter{}, 1000)
	if err != nil {
		r.t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Kind)
	}
	return out
}

func (r *rig) lastAudit(kind string) map[string]string {
	r.t.Helper()
	l, _ := r.m.Log(installLog)
	es, err := l.Query(audit.Filter{Kind: kind}, 1000)
	if err != nil || len(es) == 0 {
		r.t.Fatalf("no %s audit entry (%v)", kind, err)
	}
	return es[0].Fields // Query returns the newest first
}

// errWriteFailed is what the injected write failure returns.
var errWriteFailed = errors.New("injected: identity.json write failed")

// failWrites makes every write of identity.json by the rule paths fail,
// as a full disk would, and counts the attempts. Portable: no file flags.
func (r *rig) failWrites(on bool) *int {
	n := new(int)
	if on {
		r.m.testWriteIdentity = func(*identityDisk) error { *n++; return errWriteFailed }
	} else {
		r.m.testWriteIdentity = nil
	}
	return n
}

var ctxb = context.Background()

// --- the move from version 1 ----------------------------------------------

func TestAdoptKeepsVaultsKeysWindowsAndCode(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev", "prod")
	dev, prod := r.mustUnlock("dev"), r.mustUnlock("prod")
	oldID := r.read("identity.json")
	devFile, prodFile := r.read("vaults/dev/vault.json"), r.read("vaults/prod/vault.json")
	oldRec := r.identity().Recovery

	p := r.touch.count()
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatal(err)
	}
	if got := r.touch.count() - p; got != 1 {
		t.Fatalf("the move asked Touch ID %d times, want 1", got)
	}
	id := r.identity()
	if !id.ruled() || !isTouchIDOnly(id.Rule.K, id.Rule.methodIDs()) {
		t.Fatalf("rule after the move: %+v", id.Rule)
	}
	// Non-destructive: vault files, the recovery record and the old identity
	// (as the kept copy) are byte for byte as before.
	if !bytes.Equal(r.read("vaults/dev/vault.json"), devFile) || !bytes.Equal(r.read("vaults/prod/vault.json"), prodFile) {
		t.Fatal("the move changed a vault file")
	}
	if !bytes.Equal(r.read(backupName), oldID) {
		t.Fatal("the kept copy is not the old identity.json")
	}
	if !bytes.Equal(id.Recovery.Blob, oldRec.Blob) || !bytes.Equal(id.Recovery.Salt, oldRec.Salt) {
		t.Fatal("the recovery record changed")
	}
	// After a restart: each vault keeps its own disk key and its own window.
	r.m = r.open()
	if k, err := r.m.Unlock(ctxb, "dev", "unlock dev", time.Minute); err != nil || !bytes.Equal(k, dev) {
		t.Fatalf("dev after the move: %v", err)
	}
	list, _ := r.m.List()
	for _, v := range list {
		want := StateLocked
		if v.Name == "dev" {
			want = StateOpen
		}
		if v.State != want {
			t.Fatalf("%s is %s: opening dev changed another vault", v.Name, v.State)
		}
	}
	_ = r.m.Lock("dev")
	if !bytes.Equal(r.mustUnlock("prod"), prod) {
		t.Fatal("prod's disk key changed")
	}
	if bytes.Equal(dev, prod) {
		t.Fatal("vaults share a disk key")
	}
	// The same 12 words still open the master key.
	if _, err := openRecovery(r.code, r.identity().Recovery); err != nil {
		t.Fatalf("the old code no longer opens: %v", err)
	}
}

func TestAdoptCancelledWritesNothing(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	before := r.read("identity.json")
	r.touch.set(false)
	if err := r.m.AdoptUnlockRule(ctxb); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("cancelled move: %v", err)
	}
	r.touch.set(true)
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a cancelled move changed identity.json")
	}
	if _, err := os.Stat(filepath.Join(r.root, backupName)); !os.IsNotExist(err) {
		t.Fatal("a cancelled move kept a copy")
	}
	r.mustUnlock("dev")
}

func TestAdoptFailedWriteKeepsVersion1(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	dev := r.mustUnlock("dev")
	before := r.read("identity.json")
	tried := r.failWrites(true)
	if err := r.m.AdoptUnlockRule(ctxb); !errors.Is(err, errWriteFailed) {
		t.Fatalf("the move did not hit the failed write: %v", err)
	}
	if *tried != 1 {
		t.Fatalf("identity.json write attempted %d times, want 1", *tried)
	}
	r.failWrites(false)
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a failed move changed identity.json")
	}
	if _, err := openRecovery(r.code, r.identity().Recovery); err != nil {
		t.Fatalf("the code no longer opens after a failed move: %v", err)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev no longer opens after a failed move")
	}
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatalf("second move: %v", err)
	}
	if !r.identity().ruled() {
		t.Fatal("not moved")
	}
}

func TestRestoreTouchIDOnlyBringsBackVersion1(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	dev := r.mustUnlock("dev")
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatal(err)
	}
	r.create("later") // made after the move
	later := r.mustUnlock("later")
	if err := r.m.RestoreTouchIDOnly(); err != nil {
		t.Fatal(err)
	}
	if r.identity().ruled() {
		t.Fatal("still on the rule format")
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) || !bytes.Equal(r.mustUnlock("later"), later) {
		t.Fatal("a vault does not open after going back")
	}
	if _, err := os.Stat(filepath.Join(r.root, backupName)); !os.IsNotExist(err) {
		t.Fatal("the copy was not removed")
	}
}

func TestStrongerRuleDropsTheKeptCopy(t *testing.T) {
	r := newRig(t)
	r.setupV1()
	r.create("dev")
	if err := r.m.AdoptUnlockRule(ctxb); err != nil {
		t.Fatal(err)
	}
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	// The copy would open every vault with Touch ID alone.
	if _, err := os.Stat(filepath.Join(r.root, backupName)); !os.IsNotExist(err) {
		t.Fatal("a copy that bypasses the stronger rule was kept")
	}
	if err := r.m.RestoreTouchIDOnly(); !errors.Is(err, ErrNoBackup) {
		t.Fatalf("restore: %v", err)
	}
}

// --- the global rule -----------------------------------------------------

func TestGlobalRuleTwoMethodsAndSpare(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev", "prod")
	dev, prod := r.mustUnlock("dev"), r.mustUnlock("prod")
	r.addKey("keyA")
	r.addKey("keyB")
	// The app's confirmation window: a key cannot show what it approves.
	conf := &confirmLog{ok: true}
	r.m.confirm = conf.fn
	// Changing the rule needs the current one (Touch ID): one prompt.
	p := r.touch.count()
	if err := r.m.SetUnlockRule(ctxb, "require a key", 2, [][]string{{MethodTouchID}, {"keyA", "keyB"}}); err != nil {
		t.Fatal(err)
	}
	if r.touch.count()-p != 1 {
		t.Fatal("changing the rule did not ask the current rule")
	}
	// Every vault now needs Touch ID and a key; disk keys are unchanged.
	if !bytes.Equal(r.mustUnlock("dev"), dev) || !bytes.Equal(r.mustUnlock("prod"), prod) {
		t.Fatal("a disk key changed with the rule")
	}
	r.keys.plug("keyA", false) // the spare answers for the same slot
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("the spare did not open")
	}
	r.keys.plug("keyB", false)
	if _, err := r.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("Touch ID alone opened a two-method rule: %v", err)
	}
	// Weakening is refused unless the current rule is met first.
	before := r.read("identity.json")
	if err := r.m.SetUnlockRule(ctxb, "weaken", 1, touchIDOnly()); !errors.Is(err, ErrRuleNotMet) {
		t.Fatalf("weakened without a key: %v", err)
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a refused change wrote identity.json")
	}
	r.keys.plug("keyB", true)
	// A failed write leaves the rule as it was.
	tried := r.failWrites(true)
	if err := r.m.SetUnlockRule(ctxb, "weaken", 1, touchIDOnly()); !errors.Is(err, errWriteFailed) || *tried != 1 {
		t.Fatalf("failed write: %v (tried %d)", err, *tried)
	}
	r.failWrites(false)
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a failed rule change wrote identity.json")
	}
	if err := r.m.SetUnlockRule(ctxb, "weaken", 1, touchIDOnly()); err != nil {
		t.Fatal(err)
	}
	if s := conf.shown(); len(s) == 0 || s[len(s)-1] != "|weaken|testkey" {
		t.Fatalf("the key approved the change without showing it: %v", s)
	}
	f := r.lastAudit(AuditUnlockRuleSet)
	if f["from"] != "k=2 touchid|keyA,keyB" || f["to"] != "k=1 touchid" {
		t.Fatalf("audit: %v", f)
	}
	// A rule naming one method twice is refused (a spare counts once).
	if err := r.m.SetUnlockRule(ctxb, "x", 2, [][]string{{"keyA"}, {"keyA"}}); err == nil {
		t.Fatal("one method in two slots accepted")
	}
}

// --- recovery ------------------------------------------------------------

// No usable Touch ID (fingerprints changed): Recover re-enrols Touch ID and
// keeps the person's rule as it was.
func TestRecoverKeepsTheRule(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateEnrollmentChange()
	if _, err := r.unlock("dev"); !errors.Is(err, sealer.ErrKeyInvalidated) {
		t.Fatalf("dead Touch ID: %v", err)
	}
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatal(err)
	}
	id := r.identity()
	if id.Rule.K != 2 || describeRule(id.Rule.K, id.Rule.methodIDs()) != "k=2 touchid|keyA" {
		t.Fatalf("recovery changed the rule: %s", describeRule(id.Rule.K, id.Rule.methodIDs()))
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after recovery")
	}
	r.keys.plug("keyA", false)
	if _, err := r.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatal("recovery weakened the rule")
	}
}

// A key that is only unplugged must not let the code bypass the rule, and
// Recover is refused while Touch ID works whatever else is missing.
func TestRecoverRefusedWhileTouchIDWorks(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.keys.plug("keyA", false)
	before := r.read("identity.json")
	if err := r.m.Recover(ctxb, r.code); !errors.Is(err, ErrSealerKeyUsable) {
		t.Fatalf("recover with Touch ID working: %v", err)
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a refused recovery wrote identity.json")
	}
}

// A key lost for good: the app cannot tell lost from unplugged, so nothing
// happens by itself. The person chooses a new rule with the 12 words.
func TestLostKeyIsDroppedOnlyByAnExplicitReset(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.keys.plug("keyA", false) // gone for good
	if _, err := r.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatal("opened without the key")
	}
	if err := r.m.SetUnlockRule(ctxb, "drop the key", 1, touchIDOnly()); err == nil {
		t.Fatal("changed the rule without meeting it")
	}
	before := r.read("identity.json")
	if err := r.m.ResetUnlockRule(ctxb, "abandon ability able about above absent absorb abstract absurd abuse access accident", 1, touchIDOnly()); err == nil {
		t.Fatal("a wrong code reset the rule")
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a wrong code changed identity.json")
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, touchIDOnly()); err != nil {
		t.Fatal(err)
	}
	f := r.lastAudit(AuditUnlockRuleReset)
	if f["by"] != "recovery-code" || f["from"] != "k=2 touchid|keyA" || f["to"] != "k=1 touchid" {
		t.Fatalf("audit: %v", f)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after the reset")
	}
}

// Touch ID dead and the key lost: Recover brings Touch ID back (rule kept),
// then the person drops the key. Both steps with the same 12 words.
func TestDeadTouchIDAndLostKey(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateEnrollmentChange()
	r.keys.plug("keyA", false)
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatal(err)
	}
	if _, err := r.unlock("dev"); !errors.Is(err, ErrRuleNotMet) {
		t.Fatal("recovery alone dropped the key")
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, touchIDOnly()); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after recovery and reset")
	}
}

// A Mac without Touch ID whose rule uses another method: losing it is a
// reset with the code to a method that still works. No Touch ID is needed.
func TestNoTouchIDRuleOnOtherMethods(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.addKey("keyA")
	r.addKey("keyB")
	if err := r.m.SetUnlockRule(ctxb, "use the key", 1, [][]string{{"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateEnrollmentChange() // no usable Touch ID from here on
	r.enc.noCreate = true            // and none can be made
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("the key alone does not open")
	}
	r.keys.plug("keyA", false) // lost
	p := r.touch.count()
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, [][]string{{"keyB"}}); err != nil {
		t.Fatal(err)
	}
	if r.touch.count() != p {
		t.Fatal("the reset asked Touch ID")
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev with the remaining key")
	}
}

// Limitation, pinned: with no Touch ID and no other working method,
// nothing can seal a new rule. The code still opens the master key, the
// files are untouched, and adding a method (a later PR) is the way out.
func TestNoWorkingMethodAtAllIsRefusedWithoutDamage(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	r.enc.SimulateEnrollmentChange()
	r.enc.noCreate = true
	before := r.read("identity.json")
	if err := r.m.Recover(ctxb, r.code); err == nil {
		t.Fatal("recovered without any way to make a Touch ID key")
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, touchIDOnly()); err == nil {
		t.Fatal("reset to a dead Touch ID key")
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("identity.json changed")
	}
	if _, err := openRecovery(r.code, r.identity().Recovery); err != nil {
		t.Fatalf("the code no longer opens the master key: %v", err)
	}
	if r.enc.Keys() != 1 {
		t.Fatalf("enclave keys = %d: a failed recovery left a key behind", r.enc.Keys())
	}
}

// Partial failure: the write of identity.json fails. Nothing changes, the
// new Touch ID key is dropped, and the same code works on retry.
func TestRecoveryPartialFailureKeepsEverything(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.addKey("keyA")
	if err := r.m.SetUnlockRule(ctxb, "require the key", 2, [][]string{{MethodTouchID}, {"keyA"}}); err != nil {
		t.Fatal(err)
	}
	r.enc.SimulateEnrollmentChange()
	before := r.read("identity.json")
	rec := r.identity().Recovery
	keys := r.enc.Keys()
	tried := r.failWrites(true)
	if err := r.m.Recover(ctxb, r.code); !errors.Is(err, errWriteFailed) {
		t.Fatalf("recover did not hit the failed write: %v", err)
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, [][]string{{"keyA"}}); !errors.Is(err, errWriteFailed) {
		t.Fatalf("reset did not hit the failed write: %v", err)
	}
	if *tried != 2 {
		t.Fatalf("identity.json writes attempted %d times, want 2", *tried)
	}
	r.failWrites(false)
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("a failed recovery changed identity.json")
	}
	if cur := r.identity().Recovery; !bytes.Equal(cur.Blob, rec.Blob) || !bytes.Equal(cur.Salt, rec.Salt) {
		t.Fatal("the recovery record changed")
	}
	if describeRule(r.identity().Rule.K, r.identity().Rule.methodIDs()) != "k=2 touchid|keyA" {
		t.Fatal("the rule changed after a failed write")
	}
	if r.enc.Keys() != keys {
		t.Fatalf("enclave keys %d -> %d: a failed recovery left its new key", keys, r.enc.Keys())
	}
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after the retried recovery")
	}
}

// MethodsUsable reports each registered method's own prompt-free check:
// configuration (registered, in the rule) is not the same as working on
// this Mac, and an unplugged key is not reported lost.
func TestMethodsUsableIsSeparateFromTheRule(t *testing.T) {
	// Version 1: the one Touch ID key, reported as "touchid".
	r := newRig(t)
	r.setupV1()
	got, err := r.m.MethodsUsable(ctxb)
	if err != nil || len(got) != 1 || !got[MethodTouchID] {
		t.Fatalf("version 1: %v %v", got, err)
	}
	r.enc.SimulateEnrollmentChange()
	if got, _ := r.m.MethodsUsable(ctxb); got[MethodTouchID] {
		t.Fatal("version 1 after a fingerprint change still usable")
	}

	// Version 2: a key registered but not in the rule is reported too, and
	// unplugging it does not make it "lost".
	r = newRig(t)
	r.setupV2()
	r.addKey("keyA")
	before := r.touch.count()
	got, err = r.m.MethodsUsable(ctxb)
	if err != nil || len(got) != 2 || !got[MethodTouchID] || !got["keyA"] {
		t.Fatalf("version 2: %v %v", got, err)
	}
	r.keys.plug("keyA", false)
	if got, _ := r.m.MethodsUsable(ctxb); !got["keyA"] {
		t.Fatal("an unplugged key was reported lost")
	}
	if info, _, _ := r.m.UnlockRule(); len(info.Slots) != 1 || info.Slots[0][0] != MethodTouchID {
		t.Fatalf("rule changed: %v", info)
	}
	r.enc.SimulateEnrollmentChange()
	if got, _ := r.m.MethodsUsable(ctxb); got[MethodTouchID] || !got["keyA"] {
		t.Fatalf("after a fingerprint change: %v", got)
	}
	if r.touch.count() != before {
		t.Fatal("MethodsUsable showed a Touch ID prompt")
	}

	// No installation.
	if _, err := newRig(t).m.MethodsUsable(ctxb); !errors.Is(err, ErrNoInstallation) {
		t.Fatalf("no installation: %v", err)
	}
}

// A Mac with no usable Touch ID (no sensor, none paired, none enrolled):
// the method step fails with ErrNoBiometry, not "not approved" and not an
// OS code; nothing is written, no key is left, and the code stays waiting
// until Touch ID works. (The engine refuses earlier, before any code is
// shown; that is tested in core/bridge.)
func TestSetupWithoutTouchID(t *testing.T) {
	r := newRig(t)
	r.enc.SimulateNoBiometry(true)
	if err := r.m.BeginSetup(ctxb, func(c string) error { r.code = c; return nil }, func(string) error { return nil }); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(r.root, "identity.json")); !os.IsNotExist(err) {
		t.Fatalf("identity.json written by the recovery step: %v", err)
	}
	err := r.m.FinishSetup(ctxb, MethodTouchID)
	if !errors.Is(err, sealer.ErrNoBiometry) || errors.Is(err, sealer.ErrNotApproved) {
		t.Fatalf("finish without Touch ID: %v", err)
	}
	if _, err := os.Stat(filepath.Join(r.root, "identity.json")); !os.IsNotExist(err) {
		t.Fatalf("identity.json written: %v", err)
	}
	if r.enc.Keys() != 0 || r.touch.count() != 0 || !r.m.SetupPending() {
		t.Fatalf("keys %d prompts %d pending %v", r.enc.Keys(), r.touch.count(), r.m.SetupPending())
	}
	if err := r.m.FinishSetup(ctxb, "macpassword"); !errors.Is(err, ErrMethodNotAvailable) {
		t.Fatalf("a method that is not built: %v", err)
	}
	// Once Touch ID works, the same code finishes setup and recovers.
	r.enc.SimulateNoBiometry(false)
	if err := r.m.FinishSetup(ctxb, MethodTouchID); err != nil {
		t.Fatal(err)
	}
	if r.m.SetupPending() {
		t.Fatal("still pending after setup")
	}
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.enc.SimulateEnrollmentChange()
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatalf("the code shown in the recovery step does not recover: %v", err)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after recovery")
	}
	// The combined Setup on a Mac without Touch ID leaves nothing pending.
	r2 := newRig(t)
	r2.enc.SimulateNoBiometry(true)
	if err := r2.m.Setup(ctxb, func(string) error { return nil }, func(string) error { return nil }); !errors.Is(err, sealer.ErrNoBiometry) {
		t.Fatalf("combined setup: %v", err)
	}
	if r2.m.SetupPending() {
		t.Fatal("combined setup left a code pending")
	}
}

// Touch ID out of reach for now (the lid closed, the keyboard unpaired):
// unlock says so, nothing is recovered or rewritten, and the same key
// works again once Touch ID is back. Both file versions.
func TestUnlockWhileTouchIDUnavailable(t *testing.T) {
	for _, v := range []string{"v1", "v2"} {
		r := newRig(t)
		if v == "v1" {
			r.setupV1()
		} else {
			r.setupV2()
		}
		r.create("dev")
		dev := r.mustUnlock("dev")
		before := r.read("identity.json")
		r.enc.SimulateNoBiometry(true)
		_, err := r.unlock("dev")
		if !errors.Is(err, sealer.ErrNoBiometry) || errors.Is(err, sealer.ErrNotApproved) {
			t.Fatalf("%s unlock without Touch ID: %v", v, err)
		}
		// The key still works, so recovery does not start over it.
		if err := r.m.Recover(ctxb, r.code); !errors.Is(err, ErrSealerKeyUsable) {
			t.Fatalf("%s recover while Touch ID is only out of reach: %v", v, err)
		}
		if !bytes.Equal(r.read("identity.json"), before) {
			t.Fatalf("%s identity.json changed", v)
		}
		r.enc.SimulateNoBiometry(false)
		if !bytes.Equal(r.mustUnlock("dev"), dev) {
			t.Fatalf("%s dev after Touch ID came back", v)
		}
	}
}

// The recovery boundary on a Mac where Touch ID is gone (the key was
// invalidated) and cannot be set up again. The 12 words are right, but
// with Touch ID the only method there is nothing to save a replacement to:
// Recover and ResetUnlockRule fail with nothing written, and the vaults
// stay closed. This is the limitation, not a restoration. Once Touch ID
// can be set up again, the same words recover the same vaults.
func TestRecoveryWithoutTouchIDCannotFinish(t *testing.T) {
	r := newRig(t)
	r.setupV2()
	r.create("dev")
	dev := r.mustUnlock("dev")
	r.enc.SimulateEnrollmentChange()
	r.enc.SimulateNoBiometry(true)
	before := r.read("identity.json")
	keys := r.enc.Keys()

	if err := r.m.Recover(ctxb, r.code); !errors.Is(err, sealer.ErrNoBiometry) {
		t.Fatalf("recover without Touch ID: %v", err)
	}
	if err := r.m.ResetUnlockRule(ctxb, r.code, 1, touchIDOnly()); err == nil {
		t.Fatal("reset to Touch ID alone succeeded on a Mac without Touch ID")
	}
	if _, err := r.unlock("dev"); err == nil {
		t.Fatal("dev opened with no working method")
	}
	if !bytes.Equal(r.read("identity.json"), before) {
		t.Fatal("identity.json changed")
	}
	if r.enc.Keys() != keys {
		t.Fatalf("enclave keys %d, want %d", r.enc.Keys(), keys)
	}
	r.enc.SimulateNoBiometry(false)
	if err := r.m.Recover(ctxb, r.code); err != nil {
		t.Fatalf("recover once Touch ID is back: %v", err)
	}
	if !bytes.Equal(r.mustUnlock("dev"), dev) {
		t.Fatal("dev after recovery")
	}
}
