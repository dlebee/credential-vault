package vaults

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/statemac"
)

// The rule record. identity.json says which methods open the master key
// and how many must answer. Any process of the user can write that file,
// and a rule change seals the same master key again, so an earlier copy
// of the file (with its key files) would still open it under the earlier
// rule: fewer methods, or a method that was removed.
//
// So identity.json carries a MAC of its rule, made with the state key
// each time the app writes the rule while the key is in memory. Once the
// key is in memory, an identity.json whose rule does not match its record
// is refused: it opens no vault and approves nothing. The way out is the
// same as for every refused file (Trust changed files), or the recovery
// code, which replaces the rule.
//
// The record on disk proves the app wrote this rule, not that it is the
// latest one: an earlier identity.json, which carries the record it had
// then, still checks out. Nothing on disk can tell the two apart (see
// core/statemac). So the file's record is only what a newly started app
// goes by. From the first rule it accepts or writes, the app keeps the
// rule in its own memory and holds identity.json to that until it quits:
// while the app runs, a rule it did not write is refused, an earlier one
// included. Across a restart an earlier identity.json with its own record
// is accepted; a copy from before records existed has none to show.

// ruleLabel is the MAC label of the rule record.
const ruleLabel = "identity.json#rule"

// ruleFile is how a refused rule record is named to the person.
const ruleFile = "identity.json (unlock rule)"

// AuditUnlockRuleRecorded records that identity.json got its rule record
// where it had none. It is how a record removed later is told from an
// installation that never had one.
const AuditUnlockRuleRecorded = "unlock.rule-recorded"

// ruleData is what the rule record covers: what decides which methods
// open the master key. Names, the default method and methods that are
// registered but not in the rule are left out; they change without an
// approval and open nothing.
func ruleData(id *identityDisk) []byte {
	b64 := base64.StdEncoding.EncodeToString
	if !id.ruled() {
		return statemac.Fields("v1", id.Sealer.ID, b64(id.Master))
	}
	vals := []string{"v2", strconv.Itoa(id.Rule.K), b64(id.Check)}
	for _, s := range id.Rule.Slots {
		vals = append(vals, "slot", strconv.Itoa(int(s.X)), strconv.Itoa(len(s.Options)))
		for _, o := range s.Options {
			rec, _ := findMethod(id.Methods, o.Method)
			vals = append(vals, o.Method, rec.Kind, rec.Key.ID, b64(o.Sealed), b64(o.Salt))
		}
	}
	return statemac.Fields(vals...)
}

// sealRule sets id's rule record for its rule as it is now, and audits the
// first one. Without the state key in memory the record is left as it is:
// a rule changed then no longer matches it and is refused once the key is
// there. The caller holds m.mu and writes id after.
func (m *Manager) sealRule(id *identityDisk) error {
	if id == nil || !m.keys.HasKey() {
		return nil
	}
	mac, err := m.keys.Sum(ruleLabel, ruleData(id))
	if err != nil {
		return err
	}
	if id.RuleMAC == "" {
		if err := m.audit(installLog, "", AuditUnlockRuleRecorded, nil); err != nil {
			return err
		}
	}
	id.RuleMAC = mac
	return nil
}

// pinRule remembers id's rule as the one identity.json is held to while
// the app runs. It is called once the rule checked out or was written with
// the state key in memory. The caller holds m.mu.
func (m *Manager) pinRule(id *identityDisk) {
	if id != nil && m.keys.HasKey() {
		m.rulePin = ruleData(id)
	}
}

// heldRule fails when this app holds identity.json to a rule and id's is
// another one. It is for writes and for trusting, where no approval of
// id's rule came just before. The caller holds m.mu, so the refusal is
// not reported here (the next approval reports it).
func (m *Manager) heldRule(id *identityDisk) error {
	if id == nil || m.rulePin == nil || bytes.Equal(m.rulePin, ruleData(id)) {
		return nil
	}
	return errors.New("vaults: the unlock rule in identity.json was changed outside Credential Vault, so the file is not written")
}

// checkRule checks the rule of used, the identity that just opened the
// master key, now that the state key is in memory: against the rule this
// app already accepted or wrote, or else against the file's record. An
// installation that already MACs its files but never had a rule record
// gets one here, once; after that an identity.json without one is refused.
func (m *Manager) checkRule(used *identityDisk) error {
	if used == nil || !m.keys.HasKey() {
		return nil
	}
	data := ruleData(used)
	m.mu.Lock()
	pin := m.rulePin
	m.mu.Unlock()
	var err error
	if pin != nil {
		if !bytes.Equal(pin, data) {
			err = statemac.ErrMismatch
		}
	} else {
		err = m.keys.Check(ruleLabel, data, used.RuleMAC)
		if errors.Is(err, statemac.ErrMissing) {
			recorded, rerr := m.recordFirstRule(used)
			if rerr != nil {
				return rerr
			}
			if recorded {
				err = nil
			}
		}
		if err == nil {
			m.mu.Lock()
			if m.rulePin == nil {
				m.pinRule(used)
			}
			m.mu.Unlock()
		}
	}
	switch {
	case err == nil:
		m.keys.ClearRefused([]string{ruleFile})
		return nil
	case errors.Is(err, statemac.ErrNoKey):
		return nil
	}
	return m.keys.Refuse("", ruleFile, err)
}

// recordFirstRule writes the rule record of an installation that never
// had one. It reports false when the install log shows there was one.
func (m *Manager) recordFirstRule(used *identityDisk) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	l, err := m.logger(installLog)
	if err != nil {
		return false, err
	}
	entries, err := l.Query(audit.Filter{Kind: AuditUnlockRuleRecorded}, 1)
	if err != nil {
		return false, err
	}
	if len(entries) > 0 {
		return false, nil
	}
	cur, err := loadIdentity(m.root)
	if err != nil {
		return false, err
	}
	if cur == nil || !bytes.Equal(ruleData(cur), ruleData(used)) {
		return false, errors.New("vaults: installation changed during approval")
	}
	if cur.RuleMAC != "" {
		// Written meanwhile: it counts when it checks out.
		return m.keys.Check(ruleLabel, ruleData(cur), cur.RuleMAC) == nil, nil
	}
	if err := m.sealRule(cur); err != nil {
		return false, err
	}
	if err := storeIdentity(m.root, cur); err != nil {
		return false, err
	}
	m.pinRule(cur)
	return true, nil
}

// otherKeyError is returned when identity.json opened a key that is not
// the one this app already uses. It wraps statemac.ErrOtherKey.
type otherKeyError struct{}

func (otherKeyError) Error() string {
	return "identity.json was changed outside Credential Vault and no longer opens this installation's key, so it is not used. If you did not change it, another program on this Mac did."
}

func (otherKeyError) Unwrap() error { return statemac.ErrOtherKey }

var errOtherKey error = otherKeyError{}
