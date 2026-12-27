package vaults

import (
	"bytes"
	"encoding/base64"
	"errors"
	"strconv"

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
// What the record can and cannot do:
//
//   - While the app runs, the app goes by its own memory. From the first
//     rule it accepts or writes, it holds identity.json to that rule until
//     it quits: a rule it did not write is refused, an earlier one
//     included.
//   - A newly started app has only the file. A record that checks out,
//     on an installation whose adopted mark checks out, is accepted. That
//     proves the app wrote this rule, not that it is the latest one: an
//     earlier identity.json that carries the record it had then checks out
//     too, and nothing on disk can tell the two apart (see core/statemac).
//     A program of the user that puts back a complete earlier set of files
//     while the app is not running gets the earlier rule accepted.
//   - Anything less than that is never accepted silently once vaults
//     exist: no record, no adopted mark, a record in an earlier form. The
//     rule is then neither recorded nor held to; it approves nothing, and
//     the one way on is an approval that asks the person to trust the
//     settings as they are and names the rule being trusted
//     ([Manager.ApproveTrust]), so that a weaker rule put back by another
//     program is in front of them. An installation updated from a release
//     without records gets that question once. Nothing else on disk is
//     asked whether a record ever existed: the audit log can be deleted by
//     the same program that removed the record.
//   - Only an installation with no vault at all gets its first record
//     without a question: there is nothing yet that the rule protects.

// ruleLabel is the MAC label of the rule record.
const ruleLabel = "identity.json#rule"

// ruleFile is how a refused rule record is named to the person.
const ruleFile = "identity.json (unlock rule)"

// AuditUnlockRuleRecorded records that identity.json got its rule record
// where it had none. It is history only: nothing is decided from it.
const AuditUnlockRuleRecorded = "unlock.rule-recorded"

// ErrNeedsTrust means the installation has vaults and its unlock settings
// carry no record this app can check: it was updated from a release that
// kept none, or the record or the adopted mark was removed. Nothing is
// approved under such settings. Unlocking a vault still returns its key,
// with [statemac.Keyring.Adopted] false: the caller must then get
// [Manager.ApproveTrust] before it uses the key.
var ErrNeedsTrust = errors.New("vaults: Credential Vault has not confirmed this installation's unlock settings yet. Unlock a vault to confirm them")

// ruleData is what the rule record covers: what decides which methods
// open the master key, and for each of them the key that shares are
// sealed to. Names and the default method are left out; they change
// without an approval and open nothing. Methods that are registered but
// not in the rule have their own record MAC (methodrecord.go).
func ruleData(id *identityDisk) []byte {
	b64 := base64.StdEncoding.EncodeToString
	if !id.ruled() {
		return statemac.Fields("v1", id.Sealer.ID, b64(id.Master))
	}
	vals := []string{"v3", strconv.Itoa(id.Rule.K), b64(id.Check)}
	for _, s := range id.Rule.Slots {
		vals = append(vals, "slot", strconv.Itoa(int(s.X)), strconv.Itoa(len(s.Options)))
		for _, o := range s.Options {
			rec, _ := findMethod(id.Methods, o.Method)
			vals = append(vals, o.Method, rec.Kind, rec.Key.ID, rec.Key.PublicKey, b64(o.Sealed), b64(o.Salt))
		}
	}
	return statemac.Fields(vals...)
}

// earlierRuleData is what a rule record covered before public keys were
// part of it. A record in that form is recognised only to tell it from a
// forged one; it is not accepted. Nil when id never had that form.
func earlierRuleData(id *identityDisk) []byte {
	if !id.ruled() {
		return nil
	}
	b64 := base64.StdEncoding.EncodeToString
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

// ruleRecord is how id's rule record checks out with the state key.
type ruleRecord int

const (
	// recordNone: there is no record.
	recordNone ruleRecord = iota
	// recordValid: the record matches the rule.
	recordValid
	// recordEarlier: the record matches the rule in the form used before
	// public keys were part of it.
	recordEarlier
	// recordBad: the record matches nothing: the rule was changed after
	// the record was made.
	recordBad
)

// ruleRecordOf checks id's rule record. The state key must be in memory.
func (m *Manager) ruleRecordOf(id *identityDisk) ruleRecord {
	if id == nil || id.RuleMAC == "" {
		return recordNone
	}
	if m.keys.Check(ruleLabel, ruleData(id), id.RuleMAC) == nil {
		return recordValid
	}
	if earlier := earlierRuleData(id); earlier != nil && m.keys.Check(ruleLabel, earlier, id.RuleMAC) == nil {
		return recordEarlier
	}
	return recordBad
}

// markValid reports whether id carries this installation's adopted mark.
// The state key must be in memory.
func (m *Manager) markValid(id *identityDisk) bool {
	return id != nil && id.StateMark != "" && m.keys.CheckAdoptedMark(id.StateMark) == nil
}

// settled reports whether id carries a rule record and an adopted mark
// that both check out: what a newly started app accepts without asking.
func (m *Manager) settled(id *identityDisk) bool {
	return m.ruleRecordOf(id) == recordValid && m.markValid(id)
}

// sealRule sets id's rule record for its rule as it is now, and audits the
// first one. The state key must be in memory. Whether a record may be made
// at all is the caller's question (mayRecord). The caller holds m.mu and
// writes id after.
func (m *Manager) sealRule(id *identityDisk) error {
	if id == nil {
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

// mayRecord reports whether a rule written now may get its record without
// asking the person: this app already holds identity.json to a rule, or
// the file on disk carries a record and a mark that check out, or there is
// no vault yet. Otherwise the rule is written without a record and waits
// for [Manager.ApproveTrust]. The caller holds m.mu.
func (m *Manager) mayRecord() (bool, error) {
	if !m.keys.HasKey() {
		return false, nil
	}
	if m.rulePin != nil {
		return true, nil
	}
	prev, err := loadIdentity(m.root)
	if err != nil {
		return false, err
	}
	if prev != nil && m.settled(prev) {
		return true, nil
	}
	names, err := listNames(m.root)
	if err != nil {
		return false, err
	}
	return len(names) == 0, nil
}

// pinRule remembers id's rule as the one identity.json is held to while
// the app runs. It is called once the rule checked out, was written with
// its record, or was trusted by the person. The caller holds m.mu.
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
// master key, now that the state key is in memory.
//
//   - A rule this app already holds identity.json to: used must be it.
//   - Else a record and an adopted mark that check out: the rule is
//     accepted and held to from here on.
//   - Else, with no vault on disk, the rule gets its first record.
//   - Else nothing vouches for the rule: [ErrNeedsTrust]. The installation
//     counts as not adopted until the person trusts it.
//
// A record that matches nothing is refused like any changed file.
func (m *Manager) checkRule(used *identityDisk) error {
	if used == nil || !m.keys.HasKey() {
		return nil
	}
	data := ruleData(used)
	m.mu.Lock()
	if pin := m.rulePin; pin != nil {
		m.mu.Unlock()
		if !bytes.Equal(pin, data) {
			return m.keys.Refuse("", ruleFile, statemac.ErrMismatch)
		}
		m.keys.ClearRefused([]string{ruleFile})
		return nil
	}
	state := m.ruleRecordOf(used)
	switch {
	case state == recordBad:
		m.mu.Unlock()
		return m.keys.Refuse("", ruleFile, statemac.ErrMismatch)
	case state == recordValid && m.markValid(used):
		m.pinRule(used)
		m.mu.Unlock()
		m.keys.ClearRefused([]string{ruleFile})
		return nil
	}
	names, err := listNames(m.root)
	if err != nil {
		m.mu.Unlock()
		return err
	}
	if len(names) == 0 {
		err := m.recordFirstRule(used)
		m.mu.Unlock()
		if err == nil {
			m.keys.ClearRefused([]string{ruleFile})
		}
		return err
	}
	m.mu.Unlock()
	// Files without a MAC are not refused while the question is open: the
	// answer seals them all, or nothing opens.
	m.keys.SetAdopted(false)
	return ErrNeedsTrust
}

// recordFirstRule writes the rule record of an installation that has no
// vault yet, with the public keys and record MACs of its methods. The
// caller holds m.mu.
func (m *Manager) recordFirstRule(used *identityDisk) error {
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if cur == nil || !bytes.Equal(ruleData(cur), ruleData(used)) {
		return errors.New("vaults: installation changed during approval")
	}
	m.fillKeys(cur)
	if err := m.vouchUnmarked(cur); err != nil {
		return err
	}
	if err := m.sealRule(cur); err != nil {
		return err
	}
	if err := storeIdentity(m.root, cur); err != nil {
		return err
	}
	m.pinRule(cur)
	return nil
}

// otherKeyError is returned when identity.json opened a key that is not
// the one this app already uses, or one that does not open this
// installation's vaults. It wraps statemac.ErrOtherKey.
type otherKeyError struct{}

func (otherKeyError) Error() string {
	return "identity.json was changed outside Credential Vault and no longer opens this installation's key, so it is not used. If you did not change it, another program on this Mac did. Quit and reopen Credential Vault before you try again."
}

func (otherKeyError) Unwrap() error { return statemac.ErrOtherKey }

var errOtherKey error = otherKeyError{}
