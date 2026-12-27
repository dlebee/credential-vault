package vaults

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/fido2"
)

// Steps of adding a security key to an installation that is set up. This flow
// is its own: it is not the setup wizard's, and it shares only the small
// helpers (progress, the PIN memo, the rule write).
const (
	KeyStepApprove  = "approve"  // the current method confirms it is the owner
	KeyStepPlug     = "plug"     // the new key is plugged in (it may already be)
	KeyStepPIN      = "pin"      // the new key's PIN, asked in the PIN window
	KeyStepRegister = "register" // the new key registers
	KeyStepSeal     = "seal"     // the new key seals its share of the unlock
)

// AddSecurityKey adds one more security key to a set-up installation, as one
// more way to meet the rule (any one key opens). It asks the current method to
// approve first, waits for a key that is not added yet to be present, registers
// it, seals the master key with it, and only then writes identity.json, once. A
// failure or a cancel leaves the methods and the rule as they were. It always
// asks for the PIN, token or not: it changes who can open the vaults.
func (m *Manager) AddSecurityKey(ctx context.Context, label string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	ctx = fido2.WithFreshPIN(ctx)
	e, ok := m.methods()[MethodFIDO2].(Enroller)
	if !ok {
		return errSecurityKeysUnavailable
	}
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cur == nil || !cur.ruled() {
		return fmt.Errorf("vaults: security key: %w", ErrNoInstallation)
	}
	from := cur.Rule.methodIDs()
	if cur.Rule.K != 1 || len(from) != 1 {
		return errors.New("vaults: security key: this rule asks for several methods; change it with the full rule editor")
	}
	id := nextSetupID(cur, MethodFIDO2)
	if err := checkNewMethodIn(cur, id); err != nil {
		return err
	}
	if lim, ok := MaxPerKind[MethodFIDO2]; ok && countKind(cur, MethodFIDO2) >= lim {
		return ErrTooManyMethods
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = fmt.Sprintf("Security key %d", countKind(cur, MethodFIDO2)+1)
	}
	ctx, forgetPIN := WithKeyPINMemo(withRegisteredKeys(ctx, cur.Methods))
	defer forgetPIN()

	saved := *cur
	var master []byte
	if err := stepped(ctx, KeyStepApprove, func() error {
		var err error
		master, _, err = m.approveMaster(ctx, &saved, "", "Add a security key to how Credential Vault unlocks")
		if err != nil {
			m.noteApproval(installLog, "", "unlock-rule", err)
			return fmt.Errorf("vaults: security key: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: security key: %w", err)
	}

	// Plug in the new key: it may already be there. Only a screen with a
	// Continue button waits; otherwise registering says if there is no new key.
	if err := awaitKey(ctx, KeyStepPlug, m.secKeys, registeredKeys(ctx)); err != nil {
		return err
	}
	var rec MethodRecord
	if err := stepped(ctx, KeyStepRegister, func() error {
		var err error
		rec, err = e.Enroll(ctx, id, label)
		return err
	}); err != nil {
		return err
	}
	if err := m.vouch(&rec); err != nil {
		return err
	}
	var sealed []byte
	if err := stepped(ctx, KeyStepSeal, func() error {
		var err error
		sealed, err = m.methods()[MethodFIDO2].Wrap(ctx, rec, master)
		if err != nil {
			return fmt.Errorf("vaults: security key: seal: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	next := cloneRule(saved.Rule)
	next.Slots[0].Options = append(next.Slots[0].Options, optionDisk{Method: id, Sealed: sealed})
	if err := next.validate(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(now, &saved) {
		return errors.New("vaults: security key: installation changed")
	}
	if err := checkNewMethodIn(now, id); err != nil {
		return err
	}
	rec.Added = m.now().UTC().Format("2006-01-02T15:04:05Z07:00")
	out := saved
	out.Methods = append(append([]MethodRecord(nil), now.Methods...), rec)
	out.Rule = next
	out.StateMark = now.StateMark
	out.Primary = now.Primary
	if err := m.writeIdentity(&out); err != nil {
		return err
	}
	if err := m.audit(installLog, "", AuditMethodAdded, map[string]string{"id": id, "kind": MethodFIDO2}); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditUnlockRuleSet, map[string]string{
		"from": describeRule(saved.Rule.K, from),
		"to":   describeRule(next.K, next.methodIDs()),
	})
}
