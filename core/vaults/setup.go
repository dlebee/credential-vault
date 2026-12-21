package vaults

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"time"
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
	// Touch ID makes its enclave key here; any other built-in method that
	// can register itself (Mac password, a security key, a passkey) is
	// enrolled through its Enroller, the same as when added later.
	var pw Enroller
	if method != MethodTouchID {
		e, ok := m.methods()[method].(Enroller)
		if !ok {
			return fmt.Errorf("%w (%q)", ErrMethodNotAvailable, method)
		}
		if err := e.Available(ctx); err != nil {
			return fmt.Errorf("vaults: setup: %w", err)
		}
		pw = e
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

	var rec MethodRecord
	if pw != nil {
		label := "Credential Vault"
		if method == MethodMacPassword {
			label = ""
		}
		if method == MethodFIDO2 {
			label = "Security key" // the name the person sees; Rename changes it
		}
		err = stepped(ctx, StepRegister, func() (e error) {
			rec, e = pw.Enroll(ctx, method, label)
			return e
		})
		if err != nil {
			return fmt.Errorf("vaults: setup: %w", err)
		}
	} else {
		ref, err := m.sealer.CreateKey(ctx, SealerLabel)
		if err != nil {
			return fmt.Errorf("vaults: setup: create sign-in key: %w", err)
		}
		rec = MethodRecord{ID: MethodTouchID, Kind: MethodTouchID, Key: keyRefDisk{ID: ref.ID, Label: ref.Label}}
	}
	rollback := func() {
		if pw == nil || method == MethodMacPassword {
			m.abandonKey(rec.sealerRef()) // an enclave key of this Mac
			return
		}
		_ = pw.Forget(context.Background(), rec)
	}

	// A new installation starts with the unlock rule "this method alone".
	var stored *identityDisk
	err = stepped(ctx, StepSeal, func() (e error) {
		stored, e = m.ruleIdentity(ctx, identityDisk{Created: m.now(), Recovery: p.rec},
			[]MethodRecord{rec}, master, 1, [][]string{{rec.ID}})
		return e
	})
	if err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}

	var plain []byte
	if pb, ok := m.methods()[method].(interface{ provenByWrap() bool }); ok && pb.provenByWrap() {
		// Sealing just used the live method: no second approval.
		plain = append([]byte(nil), master...)
	} else {
		plain, err = m.unwrapMaster(ctx, stored, SetupFinishReason)
		if err != nil {
			m.noteApproval(installLog, "", "setup", err)
			rollback()
			return fmt.Errorf("vaults: setup: %w", err)
		}
	}
	if !bytes.Equal(plain, master) {
		wipe(plain)
		rollback()
		return errors.New("vaults: setup: unwrapped master key did not match")
	}
	wipe(plain)
	// A new installation MACs its state files from the start.
	if err := m.keys.SetMaster(master); err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}
	mark, err := m.keys.AdoptedMark()
	if err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}
	stored.StateMark = mark

	m.mu.Lock()
	cur, err := loadIdentity(m.root)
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
	if err := storeIdentity(m.root, stored); err != nil {
		m.mu.Unlock()
		rollback()
		return err
	}
	m.noteRuled(stored)
	if err := m.audit(installLog, "", AuditRecoveryCreated, nil); err != nil {
		_ = os.Remove(identityPath(m.root))
		m.mu.Unlock()
		rollback()
		return err
	}
	m.pending = nil
	m.mu.Unlock()
	if method == MethodFIDO2 {
		// The wizard may add a backup key right away: keep the master key in
		// memory for that, a short while, and never ask the first key again.
		m.keepSetupMaster(p.master)
	}
	p.wipe()
	m.keys.SetAdopted(true)
	return nil
}

// setupKeepTTL is how long the wizard can still add a backup key without
// approving again.
const setupKeepTTL = 10 * time.Minute

func (m *Manager) keepSetupMaster(master []byte) {
	m.setupKeepMu.Lock()
	defer m.setupKeepMu.Unlock()
	if m.setupKeep != nil {
		wipe(m.setupKeep)
	}
	if m.setupKeepTimer != nil {
		m.setupKeepTimer.Stop()
	}
	m.setupKeep = append([]byte(nil), master...)
	m.setupKeepTimer = time.AfterFunc(setupKeepTTL, m.EndSetupBackup)
}

// EndSetupBackup wipes the master key the wizard kept for adding a backup
// key. The wizard calls it when it ends (finished or left); it also happens
// on its own after ten minutes.
func (m *Manager) EndSetupBackup() {
	m.setupKeepMu.Lock()
	defer m.setupKeepMu.Unlock()
	if m.setupKeep != nil {
		wipe(m.setupKeep)
		m.setupKeep = nil
	}
	if m.setupKeepTimer != nil {
		m.setupKeepTimer.Stop()
		m.setupKeepTimer = nil
	}
}

type afterSetupKey struct{}

// WithAfterSetup marks an add that is part of the setup wizard: it uses the
// master key setup kept in memory instead of asking the current method again.
func WithAfterSetup(ctx context.Context) context.Context {
	return context.WithValue(ctx, afterSetupKey{}, true)
}

// setupMaster is a copy of the kept master key when ctx is the wizard's.
func (m *Manager) setupMaster(ctx context.Context) []byte {
	if ok, _ := ctx.Value(afterSetupKey{}).(bool); !ok {
		return nil
	}
	m.setupKeepMu.Lock()
	defer m.setupKeepMu.Unlock()
	if m.setupKeep == nil {
		return nil
	}
	return append([]byte(nil), m.setupKeep...)
}
