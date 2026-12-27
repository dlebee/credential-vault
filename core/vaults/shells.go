package vaults

import (
	"context"
	"fmt"
)

// SetShells turns interactive shells on or off for one vault. Turning them
// on asks for Touch ID: a shell can read everything in the vault. Turning
// them off does not ask. A value that is already set is a no-op and does
// not prompt. The switch is stored in the vault's file and audited.
func (m *Manager) SetShells(ctx context.Context, name string, allow bool) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkName(name); err != nil {
		return err
	}
	m.mu.Lock()
	v, err := loadVault(m.root, name)
	m.mu.Unlock()
	if err != nil {
		return fmt.Errorf("vaults: shells %s: %w", name, err)
	}
	if v.Shells == allow {
		return nil
	}
	if allow {
		reason := "Allow shells in vault " + name + ". A shell can use every sign-in in it"
		if err := m.approve(ctx, name, reason); err != nil {
			m.noteApproval(name, name, "shells", err)
			return fmt.Errorf("vaults: shells %s: %w", name, err)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadVault(m.root, name)
	if err != nil {
		return fmt.Errorf("vaults: shells %s: %w", name, err)
	}
	if allow {
		// The approval named shells only. The file is checked as it is
		// now, so a window found changed without its MAC is not carried
		// along, and only the switch is sealed. The approval put the
		// state key in memory.
		if err := m.verifyBeforeChange(cur); err != nil {
			return fmt.Errorf("vaults: shells %s: %w", name, err)
		}
	}
	cur.Shells = allow
	if err := m.sealShells(ctx, &cur, "Allow shells in vault "+name); err != nil {
		return fmt.Errorf("vaults: shells %s: %w", name, err)
	}
	if err := storeVault(m.root, cur); err != nil {
		return fmt.Errorf("vaults: shells %s: %w", name, err)
	}
	return m.audit(name, name, AuditShells, map[string]string{"allow": fmt.Sprintf("%t", allow)})
}

// ShellsAllowed reports whether shells are allowed in the vault.
func (m *Manager) ShellsAllowed(name string) (bool, error) {
	if m == nil {
		return false, fmt.Errorf("vaults: nil manager")
	}
	if err := checkName(name); err != nil {
		return false, err
	}
	m.mu.Lock()
	v, err := loadVault(m.root, name)
	m.mu.Unlock()
	if err != nil {
		return false, err
	}
	if !v.Shells {
		return false, nil
	}
	// Shells being on decides access: it counts only with a valid MAC.
	if err := m.keys.Verify(v.Name, vaultFile(v.Name)+" (shells)", shellsLabel(v.Name), shellsData(v), v.ShellsMAC); err != nil {
		return false, err
	}
	return true, nil
}
