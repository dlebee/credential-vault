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
	if err := m.sealWindow(ctx, v, reason); err != nil {
		return err
	}
	return m.sealShells(ctx, v, reason)
}

// sealWindow sets v's MAC for its current window and nothing else.
func (m *Manager) sealWindow(ctx context.Context, v *storedVault, reason string) error {
	mac, err := m.keys.Seal(ctx, windowLabel(v.Name), windowData(*v), reason)
	if err != nil {
		return err
	}
	v.WindowMAC = mac
	return nil
}

// sealShells sets v's MAC for shells being on (none when they are off)
// and nothing else.
func (m *Manager) sealShells(ctx context.Context, v *storedVault, reason string) error {
	v.ShellsMAC = ""
	if !v.Shells {
		return nil
	}
	mac, err := m.keys.Seal(ctx, shellsLabel(v.Name), shellsData(*v), reason)
	if err != nil {
		return err
	}
	v.ShellsMAC = mac
	return nil
}

// verifyBeforeChange checks v, as just read again after an approval,
// before one of its protected settings is changed and sealed: an approval
// names one setting and must not make the other one, as found on disk,
// count. A file that cannot be checked because no key is in memory is
// refused once the installation MACs its files; before that, files are
// not checked yet.
func (m *Manager) verifyBeforeChange(v storedVault) error {
	err := m.verifyVault(v)
	if errors.Is(err, statemac.ErrNoKey) && !m.keys.Adopted() {
		return nil
	}
	return err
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
	return m.approveState(ctx, reason, true)
}

// ApproveWithMaster asks Touch ID with reason by unwrapping the master
// key, so the approval also puts the state key in memory. It is the
// approval that trusts the files as they are, so identity.json's rule
// record is not checked here: the caller seals it again right after. The
// master key must still be the one in use.
func (m *Manager) ApproveWithMaster(ctx context.Context, reason string) error {
	return m.approveState(ctx, reason, false)
}

func (m *Manager) approveState(ctx context.Context, reason string, checkRule bool) error {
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
	checked := id
	if !checkRule {
		checked = nil
	}
	if err := m.keepMaster(master, checked); err != nil {
		m.noteApproval(installLog, "", "approve", err)
		return err
	}
	if !checkRule {
		// The person just met this rule to trust the files as they are:
		// it is the one identity.json is held to from here on.
		m.mu.Lock()
		m.pinRule(id)
		m.mu.Unlock()
	}
	return m.auditApproved("", used)
}

// keepMaster feeds a freshly opened master key to the keyring, checks the
// installation's adopted mark with it, and checks the rule record of
// used, the identity that opened the key (nil when the recovery code
// opened it, or when the files are being trusted as they are).
//
// It fails, and the caller must stop, when the key is not the one already
// in memory: the first approval since the app started decides the state
// key, and identity.json has nothing else to vouch for it.
func (m *Manager) keepMaster(master []byte, used *identityDisk) error {
	if err := m.keys.SetMaster(master); err != nil {
		if errors.Is(err, statemac.ErrOtherKey) {
			return errOtherKey
		}
		return err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err == nil && id != nil && id.StateMark != "" {
		if err := m.keys.CheckAdoptedMark(id.StateMark); err != nil && !errors.Is(err, statemac.ErrNoKey) {
			// A mark this key did not make: stay strict and say so.
			_ = m.keys.Refuse("", "identity.json", err)
		}
	}
	return m.checkRule(used)
}

// AdoptVaults writes MACs for every vault's current settings and for the
// unlock rule in identity.json. The state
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
	// The unlock rule, as it is now, with the rest.
	id, err := loadIdentity(m.root)
	if err != nil {
		return done, err
	}
	if id != nil {
		// Only the rule an approval just went through is sealed.
		if err := m.heldRule(id); err != nil {
			return done, err
		}
		if err := m.sealRule(id); err != nil {
			return done, err
		}
		if err := storeIdentity(m.root, id); err != nil {
			return done, err
		}
		m.pinRule(id)
		m.keys.ClearRefused([]string{ruleFile})
		done = append(done, "identity.json")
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
