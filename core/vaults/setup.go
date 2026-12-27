package vaults

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/dlebee/credential-vault/core/statemac"
)

// ErrNoPendingSetup means FinishSetup found no recovery code waiting: setup
// was never begun, was cancelled, or waited longer than PendingSetupTTL.
var ErrNoPendingSetup = errors.New("vaults: setup: no recovery code is waiting; start setup again")

// ErrMethodNotAvailable means FinishSetup was asked for an unlock method
// this app does not have yet.
var ErrMethodNotAvailable = errors.New("vaults: setup: that unlock method is not available yet")

// PendingSetupTTL is how long a checked recovery code waits in memory for
// the person to pick an unlock method.
const PendingSetupTTL = 15 * time.Minute

// pendingSetup is a begun setup: the master key and its recovery wrap, in
// memory only. Nothing of it is on disk until FinishSetup writes it.
type pendingSetup struct {
	master []byte
	rec    recoveryDisk
	at     time.Time
}

func (p *pendingSetup) wipe() {
	if p != nil {
		wipe(p.master)
	}
}

// Setup is BeginSetup then FinishSetup with Touch ID, for callers that
// do both at once. A failure leaves nothing on disk and nothing pending.
//
// Setup when an identity already exists returns [ErrExists].
func (m *Manager) Setup(ctx context.Context, show func(code string) error, check func(code string) error) error {
	if err := m.BeginSetup(ctx, show, check); err != nil {
		return err
	}
	if err := m.FinishSetup(ctx, MethodTouchID); err != nil {
		m.CancelSetup()
		return err
	}
	return nil
}

// BeginSetup is the recovery-code half of setup: a random master key and
// its recovery wrap are made, show is called with the grouped code, then
// check. Both are kept in memory only, for PendingSetupTTL, until
// FinishSetup enrols an unlock method. Nothing is written and no key is
// made, so quitting before FinishSetup leaves no installation and the
// code shown never takes effect. A second BeginSetup replaces the first.
func (m *Manager) BeginSetup(ctx context.Context, show func(code string) error, check func(code string) error) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if show == nil || check == nil {
		return errors.New("vaults: setup: show and check are required")
	}
	release, err := m.claimSetup()
	if err != nil {
		return err
	}
	defer release()
	m.CancelSetup()

	master, err := randomKey()
	if err != nil {
		return err
	}
	code, rec, err := sealRecovery(m.now(), master)
	if err != nil {
		wipe(master)
		return err
	}
	codeBytes := []byte(code)
	defer wipe(codeBytes)
	if err := show(code); err != nil {
		wipe(master)
		return fmt.Errorf("vaults: setup: %w", err)
	}
	if err := check(code); err != nil {
		wipe(master)
		return fmt.Errorf("vaults: setup: %w", err)
	}
	m.mu.Lock()
	m.pending = &pendingSetup{master: master, rec: rec, at: m.now()}
	m.mu.Unlock()
	return nil
}

// SetupPending reports whether a checked recovery code is waiting for
// FinishSetup.
func (m *Manager) SetupPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.pending != nil && m.now().Sub(m.pending.at) <= PendingSetupTTL
}

// CancelSetup forgets a begun setup and wipes its master key.
func (m *Manager) CancelSetup() {
	m.mu.Lock()
	p := m.pending
	m.pending = nil
	m.mu.Unlock()
	p.wipe()
}

// claimSetup refuses when an installation exists or another setup step
// is running, and marks one as running.
func (m *Manager) claimSetup() (func(), error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return nil, err
	}
	if id != nil {
		return nil, fmt.Errorf("vaults: setup: %w", ErrExists)
	}
	if m.settingUp {
		return nil, errors.New("vaults: setup already in progress")
	}
	m.settingUp = true
	return func() {
		m.mu.Lock()
		m.settingUp = false
		m.mu.Unlock()
	}, nil
}

// FinishSetup enrols the chosen unlock method for the begun setup: a new
// key, the unlock rule "this method alone" over the master key, and one
// approval ([SetupFinishReason]) with that method that proves the rule
// opens it. Only then is identity.json written, once, and recovery.created
// audited. The methods setup can start with are Touch ID and, when this
// build has it, the Mac password ([MethodMacPassword]), so a Mac without
// Touch ID can finish setup; any other is [ErrMethodNotAvailable]. A
// failure (the method is not usable on this Mac, a cancelled prompt)
// writes nothing, removes any key it made, and keeps the code waiting so
// the person can try again.
func (m *Manager) FinishSetup(ctx context.Context, method string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	// A security key's PIN is asked once for the whole setup.
	ctx, forget := WithKeyPINMemo(ctx)
	defer forget()
	if err := m.CanEnrol(ctx, method); err != nil {
		return fmt.Errorf("vaults: setup: %w", err)
	}
	release, err := m.claimSetup()
	if err != nil {
		return err
	}
	defer release()
	m.mu.Lock()
	p := m.pending
	if p != nil && m.now().Sub(p.at) > PendingSetupTTL {
		m.pending = nil
		m.mu.Unlock()
		p.wipe()
		return ErrNoPendingSetup
	}
	m.mu.Unlock()
	if p == nil {
		return ErrNoPendingSetup
	}
	master := p.master

	// A new installation starts with the unlock rule "this method alone".
	stored, rollback, err := m.enrolAlone(ctx, identityDisk{Created: m.now(), Recovery: p.rec}, method, master, SetupFinishReason, "setup")
	if err != nil {
		return fmt.Errorf("vaults: setup: %w", err)
	}
	if deferred, _ := ctx.Value(deferredSetupKey{}).(bool); deferred {
		// The wizard is not finished: keep everything in memory and write
		// identity.json once, when its last step is done (CommitSetup).
		m.mu.Lock()
		m.draft = &setupDraft{stored: stored, master: append([]byte(nil), master...)}
		m.pending = nil
		m.mu.Unlock()
		p.wipe()
		return nil
	}
	return m.finishWrite(stored, master, p, rollback)
}

// CanEnrol says, without a prompt, whether kind is a built-in method that can
// be the installation's only one on this Mac. Touch ID is not checked here:
// making its key says so ([sealer.ErrNoBiometry]).
func (m *Manager) CanEnrol(ctx context.Context, kind string) error {
	if kind == MethodTouchID {
		return nil
	}
	e, ok := m.methods()[kind].(Enroller)
	if !ok {
		return fmt.Errorf("%w (%q)", ErrMethodNotAvailable, kind)
	}
	return e.Available(ctx)
}

// enrolAlone registers a new method of kind and returns base with that method
// as its only one: the rule "this method alone" over master, proven to open it
// with one approval that shows reason. Setup and recovery share it. Nothing is
// written; the caller writes the result, or calls rollback to drop the new
// key. On an error the new key is already dropped. action names the caller in
// the audit when the approval is refused.
func (m *Manager) enrolAlone(ctx context.Context, base identityDisk, kind string, master []byte, reason, action string) (stored *identityDisk, rollback func(), err error) {
	// Touch ID makes its enclave key here; any other built-in method that
	// can register itself (Mac password, a security key, a passkey) is
	// enrolled through its Enroller, the same as when added later.
	var rec MethodRecord
	if kind == MethodTouchID {
		ref, err := m.sealer.CreateKey(ctx, SealerLabel)
		if err != nil {
			return nil, nil, fmt.Errorf("create sign-in key: %w", err)
		}
		rec = MethodRecord{ID: MethodTouchID, Kind: MethodTouchID, Key: refDisk(ref)}
	} else {
		e, ok := m.methods()[kind].(Enroller)
		if !ok {
			return nil, nil, fmt.Errorf("%w (%q)", ErrMethodNotAvailable, kind)
		}
		label := "Credential Vault"
		if kind == MethodMacPassword {
			label = ""
		}
		if kind == MethodFIDO2 {
			label = "Security key" // the name the person sees; Rename changes it
			if err := awaitKey(ctx, StepSwap, m.secKeys, nil); err != nil {
				return nil, nil, err
			}
		}
		if err := stepped(ctx, StepRegister, func() (err error) {
			rec, err = e.Enroll(ctx, kind, label)
			return err
		}); err != nil {
			return nil, nil, err
		}
	}
	rollback = func() {
		if kind == MethodTouchID || kind == MethodMacPassword {
			m.abandonKey(rec.sealerRef()) // an enclave key of this Mac
			return
		}
		_ = m.methods()[kind].Forget(context.Background(), rec)
	}

	if err := stepped(ctx, StepSeal, func() (err error) {
		stored, err = m.ruleIdentity(ctx, base, []MethodRecord{rec}, master, 1, [][]string{{rec.ID}})
		return err
	}); err != nil {
		rollback()
		return nil, nil, err
	}

	if pb, ok := m.methods()[kind].(interface{ provenByWrap() bool }); ok && pb.provenByWrap() {
		// Sealing just used the live method: no second approval.
		return stored, rollback, nil
	}
	plain, err := m.unwrapMaster(ctx, stored, reason)
	if err != nil {
		m.noteApproval(installLog, "", action, err)
		rollback()
		return nil, nil, err
	}
	defer wipe(plain)
	if !bytes.Equal(plain, master) {
		rollback()
		return nil, nil, errors.New("unwrapped master key did not match")
	}
	return stored, rollback, nil
}

// finishWrite is the end of setup: the state key, identity.json, the audit
// entry. It is the same whether setup ends at once or when the wizard does.
func (m *Manager) finishWrite(stored *identityDisk, master []byte, p *pendingSetup, rollback func()) error {
	// An installation that appeared while the wizard was open is left
	// alone, and so is the keyring: nothing of this setup is kept.
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		rollback()
		return err
	}
	if cur != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", ErrExists)
	}
	// A new installation MACs its state files from the start. A state key
	// already in memory belongs to an installation whose identity.json is
	// gone without DestroyAll: it is not replaced.
	hadKey := m.keys.HasKey()
	wasAdopted := m.keys.Adopted()
	if err := m.keys.SetMaster(master); err != nil {
		rollback()
		if errors.Is(err, statemac.ErrOtherKey) {
			return errors.New("vaults: setup: the earlier installation's files were removed outside Credential Vault. Quit and reopen Credential Vault, then set it up again")
		}
		return fmt.Errorf("vaults: setup: %w", err)
	}
	// A setup that fails from here on leaves no key behind, so the next
	// try is not held to this one's. Whether the installation counted as
	// adopted is not this setup's to change: forgetting the key must not
	// make files without a MAC acceptable.
	rollbackKeys := rollback
	rollback = func() {
		if !hadKey {
			m.keys.Clear()
			m.keys.SetAdopted(wasAdopted)
		}
		rollbackKeys()
	}
	mark, err := m.keys.AdoptedMark()
	if err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}
	stored.StateMark = mark
	// Every method record was made by this setup.
	if err := m.vouchAll(stored); err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}

	m.mu.Lock()
	cur, err = loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		rollback()
		return err
	}
	if cur != nil {
		m.mu.Unlock()
		rollback()
		return fmt.Errorf("vaults: setup: %w", ErrExists)
	}
	if err := m.sealRule(stored); err != nil {
		m.mu.Unlock()
		rollback()
		return err
	}
	if err := storeIdentity(m.root, stored); err != nil {
		m.mu.Unlock()
		rollback()
		return err
	}
	m.pinRule(stored)
	m.noteRuled(stored)
	undo := func(err error) error {
		m.rulePin = nil
		_ = os.Remove(identityPath(m.root))
		m.mu.Unlock()
		rollback()
		return err
	}
	if err := m.audit(installLog, "", AuditRecoveryCreated, nil); err != nil {
		return undo(err)
	}
	// The installation MACs its files from its first day: say so in the
	// log, as an installation that adopted MACs later does.
	if err := m.audit(installLog, "", statemac.KindAdopted, map[string]string{"files": "new installation"}); err != nil {
		return undo(err)
	}
	m.pending = nil
	m.mu.Unlock()
	if p != nil {
		p.wipe()
	}
	m.keys.SetAdopted(true)
	return nil
}

type deferredSetupKey struct{}

// WithDeferredSetup makes FinishSetup keep the new installation in memory
// instead of writing it: the setup wizard may still add a backup key, and
// nothing is written until [Manager.CommitSetup]. If the app quits first,
// nothing was written and setup starts again.
func WithDeferredSetup(ctx context.Context) context.Context {
	return context.WithValue(ctx, deferredSetupKey{}, true)
}

// setupDraft is a finished first step of setup that is not on disk yet.
type setupDraft struct {
	stored *identityDisk
	master []byte
}

// SetupDraftPending reports whether setup is waiting for CommitSetup.
func (m *Manager) SetupDraftPending() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.draft != nil
}

// CommitSetup writes the installation the wizard built, once, atomically with
// the state key and the audit entry.
func (m *Manager) CommitSetup(ctx context.Context) error {
	m.mu.Lock()
	d := m.draft
	m.draft = nil
	m.mu.Unlock()
	if d == nil {
		return ErrNoPendingSetup
	}
	defer wipe(d.master)
	return m.finishWrite(d.stored, d.master, nil, func() {})
}

// AbortSetup throws away a wizard in progress: the draft and the recovery
// code. Nothing was written, so nothing is removed.
func (m *Manager) AbortSetup() {
	m.mu.Lock()
	d, p := m.draft, m.pending
	m.draft, m.pending = nil, nil
	m.mu.Unlock()
	if d != nil {
		wipe(d.master)
	}
	p.wipe()
}

// AddToSetupDraft adds the wizard's backup key to the installation that is not
// written yet: the first key already proved who is here, and the master key is
// in memory, so no approval is asked. The new key registers, seals its share,
// and joins the rule; nothing reaches disk until CommitSetup.
func (m *Manager) AddToSetupDraft(ctx context.Context, kind, id, label string) error {
	m.mu.Lock()
	d := m.draft
	m.mu.Unlock()
	if d == nil {
		return ErrNoPendingSetup
	}
	e, ok := m.methods()[kind].(Enroller)
	if !ok {
		return fmt.Errorf("vaults: %q cannot be registered on this Mac", kind)
	}
	if id == "" {
		id = nextSetupID(d.stored, kind)
		if label == "" {
			label = fmt.Sprintf("Security key %d", countKind(d.stored, kind)+1)
		}
	}
	if err := checkNewMethodIn(d.stored, id); err != nil {
		return err
	}
	if lim, ok := MaxPerKind[kind]; ok && countKind(d.stored, kind) >= lim {
		return ErrTooManyMethods
	}
	ctx, forgetPIN := WithKeyPINMemo(withRegisteredKeys(ctx, d.stored.Methods))
	defer forgetPIN()
	if kind == MethodFIDO2 {
		if err := awaitKey(ctx, StepSwap, m.secKeys, registeredKeys(ctx)); err != nil {
			return err
		}
	}
	var rec MethodRecord
	if err := stepped(ctx, StepRegister, func() error {
		var err error
		rec, err = e.Enroll(ctx, id, label)
		return err
	}); err != nil {
		return err
	}
	var sealed []byte
	if err := stepped(ctx, StepSeal, func() error {
		var err error
		sealed, err = m.methods()[kind].Wrap(ctx, rec, d.master)
		return err
	}); err != nil {
		return err
	}
	next := cloneRule(d.stored.Rule)
	next.Slots[0].Options = append(next.Slots[0].Options, optionDisk{Method: id, Sealed: sealed})
	if err := next.validate(); err != nil {
		return err
	}
	rec.Added = m.now().UTC().Format(time.RFC3339)
	m.mu.Lock()
	d.stored.Methods = append(append([]MethodRecord(nil), d.stored.Methods...), rec)
	d.stored.Rule = next
	m.mu.Unlock()
	return nil
}

type afterSetupKey struct{}

// WithAfterSetup marks an add as the setup wizard's backup key.
func WithAfterSetup(ctx context.Context) context.Context {
	return context.WithValue(ctx, afterSetupKey{}, true)
}

// AfterSetup reports whether ctx is the wizard's backup add.
func AfterSetup(ctx context.Context) bool {
	ok, _ := ctx.Value(afterSetupKey{}).(bool)
	return ok
}

// nextSetupID is an unused method id for kind in the draft ("fido2-2", ...).
func nextSetupID(d *identityDisk, kind string) string {
	id := kind
	for n := 2; ; n++ {
		if _, taken := findMethod(d.Methods, id); !taken {
			return id
		}
		id = fmt.Sprintf("%s-%d", kind, n)
	}
}
