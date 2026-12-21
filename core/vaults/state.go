package vaults

import (
	"context"
	"errors"
	"fmt"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/statemac"
)

// The parts of vault.json that decide access are the unlock window and
// shells being on. Each carries a MAC made with the state key. Memory,
// CPUs and the label do not decide access and are not covered.

func vaultFile(name string) string { return "vaults/" + name + "/vault.json" }

func windowLabel(name string) string { return vaultFile(name) + "#window" }
func shellsLabel(name string) string { return vaultFile(name) + "#shells" }

func windowData(v storedVault) []byte {
	return statemac.Fields(v.Name, v.UnlockFor.String())
}

func shellsData(v storedVault) []byte {
	return statemac.Fields(v.Name, "shells=on")
}

// Keys returns the state keyring this manager feeds.
func (m *Manager) Keys() *statemac.Keyring {
	if m == nil {
		return nil
	}
	return m.keys
}

// sealVault sets v's MACs for its current window and shells switch. When
// the key is not in memory and the installation has adopted MACs, it
// asks Touch ID with reason.
func (m *Manager) sealVault(ctx context.Context, v *storedVault, reason string) error {
	mac, err := m.keys.Seal(ctx, windowLabel(v.Name), windowData(*v), reason)
	if err != nil {
		return err
	}
	v.WindowMAC = mac
	v.ShellsMAC = ""
	if v.Shells {
		mac, err := m.keys.Seal(ctx, shellsLabel(v.Name), shellsData(*v), reason)
		if err != nil {
			return err
		}
		v.ShellsMAC = mac
	}
	return nil
}

// verifyVault checks v's MACs. ErrNoKey is returned when the key is not
// in memory; a refused file is reported and returned as a
// *statemac.RefusedError.
func (m *Manager) verifyVault(v storedVault) error {
	if err := m.keys.Verify(v.Name, vaultFile(v.Name), windowLabel(v.Name), windowData(v), v.WindowMAC); err != nil {
		return err
	}
	if v.Shells {
		if err := m.keys.Verify(v.Name, vaultFile(v.Name)+" (shells)", shellsLabel(v.Name), shellsData(v), v.ShellsMAC); err != nil {
			return err
		}
	}
	return nil
}

// VerifyVault checks the stored settings of vault name with the state key.
func (m *Manager) VerifyVault(name string) error {
	if err := checkName(name); err != nil {
		return err
	}
	m.mu.Lock()
	v, err := loadVault(m.root, name)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return m.verifyVault(v)
}

// unlockState is the keyring's unlocker: an approval by the unlock rule
// that unwraps the master key and keeps the state key. It approves an
// action, so a method that cannot show the reason is confirmed first.
func (m *Manager) unlockState(ctx context.Context, reason string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return statemac.ErrNoInstallation
	}
	if id.ruled() {
		m.ruledSeen.Store(true)
	}
	master, used, err := m.approveMaster(ctx, id, "", reason)
	if err != nil {
		m.noteApproval(installLog, "", "approve", err)
		return err
	}
	defer wipe(master)
	if err := m.keys.SetMaster(master); err != nil {
		return err
	}
	return m.auditApproved("", used)
}

// ApproveWithMaster asks Touch ID with reason by unwrapping the master
// key, so the approval also puts the state key in memory.
func (m *Manager) ApproveWithMaster(ctx context.Context, reason string) error {
	return m.unlockState(ctx, reason)
}

// keepMaster feeds a freshly unwrapped master key to the keyring and
// checks the installation's adopted mark with it.
func (m *Manager) keepMaster(master []byte) {
	if err := m.keys.SetMaster(master); err != nil {
		return
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil || id == nil || id.StateMark == "" {
		return
	}
	if err := m.keys.CheckAdoptedMark(id.StateMark); err != nil && !errors.Is(err, statemac.ErrNoKey) {
		// A mark this key did not make: stay strict and say so.
		_ = m.keys.Refuse("", "identity.json", err)
	}
}

// AdoptVaults writes MACs for every vault's current settings. The state
// key must be in memory. The engine calls it only right after a Touch
// ID approval that asked to trust the files as they are.
func (m *Manager) AdoptVaults() ([]string, error) {
	if !m.keys.HasKey() {
		return nil, statemac.ErrNoKey
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	names, err := listNames(m.root)
	if err != nil {
		return nil, err
	}
	var done []string
	for _, name := range names {
		v, err := loadVault(m.root, name)
		if err != nil {
			return done, err
		}
		if err := m.sealVault(context.Background(), &v, "unused"); err != nil {
			return done, err
		}
		if err := storeVault(m.root, v); err != nil {
			return done, err
		}
		done = append(done, vaultFile(name))
	}
	return done, nil
}

// MarkAdopted records in identity.json that this installation MACs its
// state files, and marks the keyring adopted. The key must be in memory.
func (m *Manager) MarkAdopted() error {
	mark, err := m.keys.AdoptedMark()
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: mark adopted: %w", ErrNoInstallation)
	}
	id.StateMark = mark
	if err := storeIdentity(m.root, id); err != nil {
		return err
	}
	m.noteRuled(id)
	m.keys.SetAdopted(true)
	return nil
}

// AdoptedBefore reports whether the install log already holds a
// state.adopted entry. An installation adopts once; a second adoption
// means its mark was removed, and needs the person to trust the files
// knowingly.
func (m *Manager) AdoptedBefore() (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.logger(installLog)
	if err != nil {
		return false, err
	}
	entries, err := l.Query(audit.Filter{Kind: statemac.KindAdopted}, 1)
	if err != nil {
		return false, err
	}
	return len(entries) > 0, nil
}

// Audit appends an entry to vault's log, or the installation log when
// vault is empty.
func (m *Manager) Audit(vault, kind string, fields map[string]string) error {
	dir := vault
	if dir == "" {
		dir = installLog
	}
	return m.note(dir, vault, kind, fields)
}
