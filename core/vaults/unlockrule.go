package vaults

import (
	"context"
	"fmt"
	"strings"
)

// unwrapMaster opens the master key with one prompt: the Touch ID key
// unwraps it (version 1), or the installation's unlock rule rebuilds it
// (version 2). Every vault's disk key stays sealed by this master key, so
// what one approval can open is the same as before rules existed.
func (m *Manager) unwrapMaster(ctx context.Context, id *identityDisk, reason string) ([]byte, error) {
	if id.ruled() {
		master, _, err := openRule(ctx, m.methods(), id.Methods, id.Rule, masterCheckLabel, id.Check, reason)
		if err != nil {
			return nil, err
		}
		return master, nil
	}
	plain, err := m.sealer.Unwrap(ctx, id.Sealer.ref(), id.Master, reason)
	if err != nil {
		return nil, err
	}
	if len(plain) != keyLen {
		wipe(plain)
		return nil, fmt.Errorf("vaults: master key is %d bytes", len(plain))
	}
	return plain, nil
}

// sameInstallation reports whether cur is still the installation saved
// before a prompt: same version and the same keys.
func sameInstallation(cur, saved *identityDisk) bool {
	if cur == nil || saved == nil || cur.Version != saved.Version {
		return false
	}
	if !cur.ruled() {
		return cur.Sealer.ID == saved.Sealer.ID
	}
	if len(cur.Methods) != len(saved.Methods) || string(cur.Check) != string(saved.Check) {
		return false
	}
	for i := range cur.Methods {
		if cur.Methods[i] != saved.Methods[i] {
			return false
		}
	}
	return true
}

// touchIDOnly is the rule every installation starts with: Touch ID alone.
func touchIDOnly() [][]string { return [][]string{{MethodTouchID}} }

// ruleIdentity returns a version-2 copy of id with the master key split by
// k over slots. No prompt: every built-in method seals with a public key.
func (m *Manager) ruleIdentity(ctx context.Context, id identityDisk, recs []MethodRecord, master []byte, k int, slots [][]string) (*identityDisk, error) {
	rule, err := protect(ctx, m.methods(), recs, master, k, slots)
	if err != nil {
		return nil, err
	}
	id.Version = ruleVersion
	id.Sealer, id.Master = keyRefDisk{}, nil
	id.Methods = append([]MethodRecord(nil), recs...)
	id.Rule = rule
	id.Check = checkOf(master, masterCheckLabel)
	return &id, nil
}

// describeRule is the audit form of a rule: "k=1 touchid" or
// "k=2 touchid|keyA,keyB".
func describeRule(k int, slots [][]string) string {
	parts := make([]string, len(slots))
	for i, s := range slots {
		parts[i] = strings.Join(s, ",")
	}
	return fmt.Sprintf("k=%d %s", k, strings.Join(parts, "|"))
}
