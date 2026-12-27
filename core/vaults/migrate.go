package vaults

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"os"
	"path/filepath"
)

// AdoptReason is the Touch ID sentence of the move to the unlock rule.
const AdoptReason = "Move Credential Vault to the new unlock settings"

// backupName is identity.json as it was before the move, kept so the move
// can be undone. It holds only what identity.json held: the master key
// wrapped by the same Touch ID key and by the recovery code. It is removed
// as soon as the rule asks for more than Touch ID alone, because it would
// open every vault with Touch ID alone.
const backupName = "identity.v1.json"

func backupPath(root string) string { return filepath.Join(root, backupName) }

// ErrNoBackup means there is no copy of the version-1 identity to restore.
var ErrNoBackup = errors.New("vaults: no copy of the earlier sign-in to restore")

// RuleInfo describes the unlock rule. It holds no key material.
type RuleInfo struct {
	// K is how many slots must answer.
	K int
	// Slots lists, per slot, the method ids that can answer for it.
	Slots [][]string
	// Methods lists the registered methods.
	Methods []MethodInfo
	// Primary is the method asked by default; "" means the rule's order.
	Primary string
	// Preferred is the security key asked first ("" when there is none).
	Preferred string
}

// MethodInfo is a registered unlock method.
type MethodInfo struct {
	ID   string
	Kind string
	// Name is the person's name for it (a security key: "Blue YubiKey");
	// Added is when it was registered, RFC 3339, or "".
	Name  string
	Added string
}

func ruleInfo(id *identityDisk) RuleInfo {
	info := RuleInfo{K: id.Rule.K, Slots: id.Rule.methodIDs(), Primary: id.Primary, Preferred: preferredKeyID(id)}
	for _, r := range id.Methods {
		info.Methods = append(info.Methods, MethodInfo{ID: r.ID, Kind: r.Kind, Name: r.Key.Label, Added: r.Added})
	}
	return info
}

// UnlockRule returns the installation's unlock rule. The boolean is false
// for a version-1 installation (Touch ID alone, before the move).
func (m *Manager) UnlockRule() (RuleInfo, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	id, err := loadIdentity(m.root)
	if err != nil {
		return RuleInfo{}, false, err
	}
	if id == nil {
		return RuleInfo{}, false, ErrNoInstallation
	}
	if !id.ruled() {
		return RuleInfo{}, false, nil
	}
	return ruleInfo(id), true, nil
}

// MethodsUsable reports, per registered method id, whether its key still
// works on this Mac (Method.Usable): it asks nothing and shows no prompt. A
// Touch ID key is not usable after the fingerprints changed or once the key
// is gone. A method that is only out of reach for now (a security key not
// plugged in) reports usable, so this never tells lost from absent.
// A version-1 installation reports its one Touch ID key as "touchid".
// A method whose kind this app does not know is left out.
func (m *Manager) MethodsUsable(ctx context.Context) (map[string]bool, error) {
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return nil, err
	}
	if id == nil {
		return nil, ErrNoInstallation
	}
	recs := id.Methods
	if !id.ruled() {
		recs = []MethodRecord{{ID: MethodTouchID, Kind: MethodTouchID, Key: id.Sealer}}
	}
	impl := m.methods()
	out := make(map[string]bool, len(recs))
	for _, r := range recs {
		meth, ok := impl[r.Kind]
		if !ok {
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		out[r.ID] = meth.Usable(ctx, r)
	}
	return out, nil
}

// AdoptUnlockRule moves a version-1 installation to the unlock rule format
// with the rule "Touch ID alone": what opens the vaults does not change.
// One Touch ID prompt opens the master key; the same Touch ID key then
// seals it as the rule's only share.
//
// Only identity.json changes. Vault files, their disk keys and the
// recovery record stay byte for byte, so every vault keeps its own key and
// its own lock window, and the same 12 words keep working. The old
// identity.json is first copied to identity.v1.json; the switch is one
// atomic rename. An installation already on the rule format is left alone.
func (m *Manager) AdoptUnlockRule(ctx context.Context) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: adopt unlock rule: %w", ErrNoInstallation)
	}
	if id.ruled() {
		return nil
	}
	saved := *id
	master, err := m.unwrapMaster(ctx, &saved, AdoptReason)
	if err != nil {
		m.noteApproval(installLog, "", "adopt-unlock-rule", err)
		return fmt.Errorf("vaults: adopt unlock rule: %w", err)
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "adopt-unlock-rule", err)
		return fmt.Errorf("vaults: adopt unlock rule: %w", err)
	}
	next, err := m.ruleIdentity(ctx, saved,
		[]MethodRecord{{ID: MethodTouchID, Kind: MethodTouchID, Key: saved.Sealer}},
		master, 1, touchIDOnly())
	if err != nil {
		return fmt.Errorf("vaults: adopt unlock rule: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	raw, err := os.ReadFile(identityPath(m.root))
	if err != nil {
		return fmt.Errorf("vaults: adopt unlock rule: %w", err)
	}
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(cur, &saved) {
		return errors.New("vaults: adopt unlock rule: installation changed")
	}
	next.StateMark = cur.StateMark
	if err := writeAtomic(backupPath(m.root), raw); err != nil {
		return fmt.Errorf("vaults: adopt unlock rule: keep a copy: %w", err)
	}
	if err := m.writeIdentity(next); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditUnlockRuleAdopted, map[string]string{
		"rule": describeRule(next.Rule.K, next.Rule.methodIDs()),
	})
}

// RestoreTouchIDOnly undoes [Manager.AdoptUnlockRule] from the copy it
// kept, so an earlier build of the app can open the vaults again. Vault
// files were never changed, so every vault (including ones created since)
// opens as before. It refuses when the copy is gone, or when its Touch ID
// key is no longer the installation's (after recovery).
func (m *Manager) RestoreTouchIDOnly() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if cur == nil {
		return ErrNoInstallation
	}
	if !cur.ruled() {
		return nil
	}
	raw, err := os.ReadFile(backupPath(m.root))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNoBackup
	}
	if err != nil {
		return err
	}
	tmp := filepath.Join(m.root, ".restore-check")
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	if err := os.WriteFile(identityPath(tmp), raw, 0o600); err != nil {
		return err
	}
	old, err := loadIdentity(tmp)
	if err != nil || old == nil || old.ruled() {
		return fmt.Errorf("vaults: the kept copy is not a usable earlier sign-in: %w", ErrNoBackup)
	}
	key, ok := findMethod(cur.Methods, MethodTouchID)
	if !ok || key.Key != old.Sealer || string(old.Recovery.Blob) != string(cur.Recovery.Blob) {
		return fmt.Errorf("vaults: the kept copy is for another Touch ID key or recovery code: %w", ErrNoBackup)
	}
	// No one is asked here, so the rule on disk must be the one this app
	// holds identity.json to.
	if err := m.heldRule(cur); err != nil {
		return err
	}
	old.StateMark = cur.StateMark
	if err := m.writeIdentity(old); err != nil {
		return err
	}
	_ = os.Remove(backupPath(m.root))
	m.ruledSeen.Store(false) // back to the Touch ID format on purpose
	return m.audit(installLog, "", AuditUnlockRuleRestored, nil)
}

// dropBackup removes the kept copy. m.mu is held.
func (m *Manager) dropBackup() {
	_ = os.Remove(backupPath(m.root))
}

// isTouchIDOnly reports whether a rule asks for Touch ID alone.
func isTouchIDOnly(k int, slots [][]string) bool {
	return k == 1 && len(slots) == 1 && len(slots[0]) == 1 && slots[0][0] == MethodTouchID
}

// SetUnlockRule replaces the installation's unlock rule: any k of slots,
// each slot a list of registered method ids. The current rule must open
// the master key first (one prompt per method it needs, with reason), so
// nobody at an unlocked Mac can weaken it without meeting it. When the
// current rule cannot be met any more, use the recovery code ([Recover]).
// Vault disk keys and the recovery record do not change.
func (m *Manager) SetUnlockRule(ctx context.Context, reason string, k int, slots [][]string) error {
	// Changing who can open the vaults always asks for the key's PIN, even
	// if a PIN/UV auth token is held.
	ctx = fido2.WithFreshPIN(ctx)
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: unlock rule: %w", ErrNoInstallation)
	}
	if !id.ruled() {
		return errors.New("vaults: unlock rule: move to the unlock settings first")
	}
	saved := *id
	master, _, err := m.approveMaster(ctx, &saved, "", reason)
	if err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}
	next, err := m.ruleIdentity(ctx, saved, saved.Methods, master, k, slots)
	if err != nil {
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(cur, &saved) {
		return errors.New("vaults: unlock rule: installation changed")
	}
	next.StateMark = cur.StateMark
	if err := m.writeIdentity(next); err != nil {
		return err
	}
	if !isTouchIDOnly(k, slots) {
		m.dropBackup()
	}
	return m.audit(installLog, "", AuditUnlockRuleSet, map[string]string{
		"from": describeRule(saved.Rule.K, saved.Rule.methodIDs()),
		"to":   describeRule(k, slots),
	})
}

// AuditUnlockRuleReset records a rule replaced with the recovery code.
const AuditUnlockRuleReset = "unlock.rule-reset"

// ResetUnlockRule replaces the unlock rule using the recovery code as
// proof instead of the current rule. It is how a person drops a security
// key they lost for good: the app cannot tell lost from unplugged, so it
// never decides that by itself, and the person chooses the new rule. The
// code already opens every vault on its own, so this grants nothing new;
// it is audited with by=recovery-code so a stolen code shows. The chosen
// methods must be able to seal now (public key or present). Nothing
// changes unless every check passes; identity.json is written in one step,
// so on any failure the previous rule and the recovery code stay.
func (m *Manager) ResetUnlockRule(ctx context.Context, code string, k int, slots [][]string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if id == nil {
		return fmt.Errorf("vaults: reset unlock rule: %w", ErrNoInstallation)
	}
	if !id.ruled() {
		return errors.New("vaults: reset unlock rule: move to the unlock settings first")
	}
	saved := *id
	master, err := openRecovery(code, saved.Recovery)
	if err != nil {
		cause := "mismatch"
		if errors.Is(err, ErrMalformedCode) {
			cause = "malformed"
		}
		_ = m.note(installLog, "", AuditRecoveryRejected, map[string]string{"cause": cause, "action": "reset-rule"})
		return fmt.Errorf("vaults: reset unlock rule: %w", err)
	}
	defer wipe(master)
	next, err := m.ruleIdentity(ctx, saved, saved.Methods, master, k, slots)
	if err != nil {
		return fmt.Errorf("vaults: reset unlock rule: %w", err)
	}
	// Before taking m.mu: keepMaster reads identity.json under it. The
	// code is the proof and the rule is replaced, so its record is not
	// checked; the key must still be the one in use.
	if err := m.keepMaster(master, nil); err != nil {
		m.noteApproval(installLog, "", "reset-rule", err)
		return fmt.Errorf("vaults: reset unlock rule: %w", err)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(cur, &saved) {
		return errors.New("vaults: reset unlock rule: installation changed")
	}
	next.StateMark = cur.StateMark
	if err := m.writeIdentity(next); err != nil {
		return err
	}
	if !isTouchIDOnly(k, slots) {
		m.dropBackup()
	}
	return m.audit(installLog, "", AuditUnlockRuleReset, map[string]string{
		"from": describeRule(saved.Rule.K, saved.Rule.methodIDs()),
		"to":   describeRule(k, slots),
		"by":   "recovery-code",
	})
}

// writeIdentity writes identity.json in one atomic step for the moves that
// change how the master key is opened, with its rule record when the state
// key is in memory. The caller built id from an identity that passed
// keepMaster (or from the recovery code's master key), and holds m.mu.
func (m *Manager) writeIdentity(id *identityDisk) error {
	if err := m.sealRule(id); err != nil {
		return err
	}
	if m.testWriteIdentity != nil {
		if err := m.testWriteIdentity(id); err != nil {
			return err
		}
	}
	if err := storeIdentity(m.root, id); err != nil {
		return err
	}
	m.pinRule(id)
	m.noteRuled(id)
	return nil
}

// writeDetails writes identity.json for a change that leaves the rule as
// it is: a name, a method registered but not in the rule, which method is
// asked first. Nobody proved the rule for it, so the rule record is not
// made again, and a file whose rule is not the one this app holds it to
// is not written back. m.mu is held.
func (m *Manager) writeDetails(id *identityDisk) error {
	if err := m.heldRule(id); err != nil {
		return err
	}
	if m.testWriteIdentity != nil {
		if err := m.testWriteIdentity(id); err != nil {
			return err
		}
	}
	if err := storeIdentity(m.root, id); err != nil {
		return err
	}
	m.noteRuled(id)
	return nil
}

// noteRuled latches that this Manager has seen the rule format (see
// ruleApprover): every successful write of a rule-format identity calls it.
func (m *Manager) noteRuled(id *identityDisk) {
	if id.ruled() {
		m.ruledSeen.Store(true)
	}
}
