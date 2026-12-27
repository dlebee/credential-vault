package vaults

import (
	"context"
	"fmt"

	"github.com/dlebee/credential-vault/core/statemac"
)

// Method records. A method's record in identity.json names the key its
// shares are sealed to: an enclave key and its public key, a security
// key's credential. Sealing for Touch ID and the Mac password asks nobody
// (it uses the public key), so a record changed by another program would
// have the next rule change seal a share, or the master key itself, to a
// key of that program's choosing.
//
// So each record carries a MAC made with the state key, set when the app
// itself made the record (the key's public key then comes from the answer
// of the call that created the key, never from a file read back). Before
// anything is sealed for a method that is already registered, its record
// must check out. That covers a method that is registered but not yet in
// the rule, which the rule record says nothing about.
//
// Records written before this existed have neither a public key nor a MAC.
// They get both once, when the person confirms the installation's settings
// (AdoptVaults) or, with no vault yet, with the first rule record. The
// public key of a method used in that same run of the app comes from the
// unwrap the person approved. For a method not used since the app started
// there is no such proof, and the key the sealer has stored is taken as it
// is, that once.

func recordLabel(id string) string { return "identity.json#method/" + id }

// recordData is what a method record's MAC covers: what decides which key
// is sealed to. The display name and the date are left out.
func recordData(r MethodRecord) []byte {
	return statemac.Fields("method-v1", r.ID, r.Kind, r.Key.ID, r.Key.PublicKey)
}

// vouch sets rec's MAC. It is for a record this app just made, or one the
// person just trusted. The state key must be in memory.
func (m *Manager) vouch(rec *MethodRecord) error {
	mac, err := m.keys.Sum(recordLabel(rec.ID), recordData(*rec))
	if err != nil {
		return err
	}
	rec.MAC = mac
	return nil
}

// vouchAll sets the MAC of every record of id: a new installation, where
// this app made them all.
func (m *Manager) vouchAll(id *identityDisk) error {
	for i := range id.Methods {
		if err := m.vouch(&id.Methods[i]); err != nil {
			return err
		}
	}
	return nil
}

// vouchUnmarked sets the MAC of the records of id that have none: records
// from before MACs existed. A record whose MAC is there and wrong is left
// as it is; trusting the settings does not launder it.
func (m *Manager) vouchUnmarked(id *identityDisk) error {
	for i := range id.Methods {
		if id.Methods[i].MAC != "" {
			continue
		}
		if err := m.vouch(&id.Methods[i]); err != nil {
			return err
		}
	}
	return nil
}

// checkRecord fails unless rec's MAC checks out. Nothing may be sealed for
// a registered method before it does.
func (m *Manager) checkRecord(rec MethodRecord) error {
	if rec.MAC != "" && m.keys.Check(recordLabel(rec.ID), recordData(rec), rec.MAC) == nil {
		return nil
	}
	return fmt.Errorf("vaults: unlock rule: the record of method %q in identity.json was not written by Credential Vault, or was changed since, so nothing is sealed for it. If you have just updated Credential Vault, unlock a vault once first; otherwise remove the method and add it again", rec.ID)
}

// checkRecords is checkRecord for every method named in slots.
func (m *Manager) checkRecords(recs []MethodRecord, slots [][]string) error {
	for _, ids := range slots {
		for _, id := range ids {
			rec, ok := findMethod(recs, id)
			if !ok {
				return fmt.Errorf("vaults: unlock method %q is not registered", id)
			}
			if err := m.checkRecord(rec); err != nil {
				return err
			}
		}
	}
	return nil
}

// noteProved remembers the public key an approved unwrap used, by key id,
// until the app quits.
func (m *Manager) noteProved(keyID, publicKey string) {
	if keyID == "" || publicKey == "" {
		return
	}
	m.provedMu.Lock()
	if m.proved == nil {
		m.proved = map[string]string{}
	}
	m.proved[keyID] = publicKey
	m.provedMu.Unlock()
}

func (m *Manager) provedKey(keyID string) string {
	m.provedMu.Lock()
	defer m.provedMu.Unlock()
	return m.proved[keyID]
}

// fillKeys gives the records of id that seal with a public key and have
// none recorded their key: the one an approved unwrap used since the app
// started, else the one the sealer has stored (see the top of this file).
// A record that gets none stays as it is, and nothing can be sealed for
// it. The caller MACs the records after.
func (m *Manager) fillKeys(id *identityDisk) {
	impl := m.methods()
	for i := range id.Methods {
		r := &id.Methods[i]
		if r.Key.PublicKey != "" {
			continue
		}
		k, ok := impl[r.Kind].(keyed)
		if !ok {
			continue
		}
		if pub := m.provedKey(r.Key.ID); pub != "" {
			r.Key.PublicKey = pub
			continue
		}
		if pub, err := k.storedKey(context.Background(), *r); err == nil {
			r.Key.PublicKey = pub
		}
	}
}
