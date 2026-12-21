package vaults

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
)

// Setup creates the shared sign-in without creating a vault: a Touch ID
// key, a random master key, the unlock rule "Touch ID alone" over it, and
// a recovery wrap. show is called with the grouped recovery code, then
// check. After both succeed, Setup opens the master key through the new
// rule with the reason [SetupFinishReason] so Touch ID is proven to work.
// The identity is written and recovery.created is audited only after that
// unwrap succeeds. Any error removes the sealer key and leaves no identity file
// and no recovery.created audit entry.
//
// Setup when an identity already exists returns [ErrExists].
func (m *Manager) Setup(ctx context.Context, show func(code string) error, check func(code string) error) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if show == nil || check == nil {
		return errors.New("vaults: setup: show and check are required")
	}

	m.mu.Lock()
	id, err := loadIdentity(m.root)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if id != nil {
		m.mu.Unlock()
		return fmt.Errorf("vaults: setup: %w", ErrExists)
	}
	if m.settingUp {
		m.mu.Unlock()
		return errors.New("vaults: setup already in progress")
	}
	m.settingUp = true
	m.mu.Unlock()
	defer func() {
		m.mu.Lock()
		m.settingUp = false
		m.mu.Unlock()
	}()

	master, err := randomKey()
	if err != nil {
		return err
	}
	defer wipe(master)

	ref, err := m.sealer.CreateKey(ctx, SealerLabel)
	if err != nil {
		return fmt.Errorf("vaults: setup: create sign-in key: %w", err)
	}
	code, rec, err := sealRecovery(m.now(), master)
	if err != nil {
		m.abandonKey(ref)
		return err
	}
	codeBytes := []byte(code)
	defer wipe(codeBytes)

	rollback := func() {
		m.mu.Lock()
		_ = os.Remove(identityPath(m.root))
		m.mu.Unlock()
		m.abandonKey(ref)
	}

	if err := show(code); err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}
	if err := check(code); err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}

	// A new installation starts with the unlock rule "Touch ID alone".
	stored, err := m.ruleIdentity(ctx, identityDisk{Created: m.now(), Recovery: rec},
		[]MethodRecord{{ID: MethodTouchID, Kind: MethodTouchID, Key: keyRefDisk{ID: ref.ID, Label: ref.Label}}},
		master, 1, touchIDOnly())
	if err != nil {
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
	}

	plain, err := m.unwrapMaster(ctx, stored, SetupFinishReason)
	if err != nil {
		m.noteApproval(installLog, "", "setup", err)
		rollback()
		return fmt.Errorf("vaults: setup: %w", err)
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
		m.abandonKey(ref)
		return fmt.Errorf("vaults: setup: %w", ErrExists)
	}
	if err := storeIdentity(m.root, stored); err != nil {
		m.mu.Unlock()
		m.abandonKey(ref)
		return err
	}
	if err := m.audit(installLog, "", AuditRecoveryCreated, nil); err != nil {
		m.mu.Unlock()
		rollback()
		return err
	}
	m.mu.Unlock()
	m.keys.SetAdopted(true)
	return nil
}
