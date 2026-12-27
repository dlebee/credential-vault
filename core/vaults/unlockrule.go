package vaults

import (
	"bytes"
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
		ask, err := m.askFor(ctx, id)
		if err != nil {
			return nil, err
		}
		master, _, err := openRuleWith(ctx, m.methods(), id.Methods, id.Rule, masterCheckLabel, id.Check, reason, ask)
		if err != nil {
			return nil, err
		}
		return master, nil
	}
	plain, err := sealerUnwrap(ctx, m.sealer, MethodRecord{ID: MethodTouchID, Kind: MethodTouchID, Key: id.Sealer}, id.Master, reason, m.noteProved)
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
	// A rule written meanwhile (another change that also prompted) is a
	// different installation state: writing over it would lose that change.
	return sameRule(cur.Rule, saved.Rule)
}

// sameRule reports whether two rules are identical, sealed bytes included.
func sameRule(a, b *ruleDisk) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.K != b.K || len(a.Slots) != len(b.Slots) {
		return false
	}
	for i := range a.Slots {
		sa, sb := a.Slots[i], b.Slots[i]
		if sa.X != sb.X || len(sa.Options) != len(sb.Options) {
			return false
		}
		for j := range sa.Options {
			oa, ob := sa.Options[j], sb.Options[j]
			if oa.Method != ob.Method || !bytes.Equal(oa.Sealed, ob.Sealed) || !bytes.Equal(oa.Salt, ob.Salt) {
				return false
			}
		}
	}
	return true
}

// cloneRule is a deep copy, so an edit never shares slices with a snapshot.
func cloneRule(r *ruleDisk) *ruleDisk {
	out := &ruleDisk{K: r.K, Slots: make([]slotDisk, len(r.Slots))}
	for i, s := range r.Slots {
		out.Slots[i] = slotDisk{X: s.X, Options: make([]optionDisk, len(s.Options))}
		for j, o := range s.Options {
			out.Slots[i].Options[j] = optionDisk{
				Method: o.Method,
				Sealed: bytes.Clone(o.Sealed),
				Salt:   bytes.Clone(o.Salt),
			}
		}
	}
	return out
}

// touchIDOnly is the rule every installation starts with: Touch ID alone.
func touchIDOnly() [][]string { return [][]string{{MethodTouchID}} }

// ruleIdentity returns a version-2 copy of id with the master key split by
// k over slots. Every option seals again: Touch ID seals with a public key
// (no prompt), but a security key needs a touch and a passkey needs Face ID,
// so a full rule change asks each of those that are in the new rule.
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
	if !inSlots(slots, id.Primary) {
		id.Primary = ""
	}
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
