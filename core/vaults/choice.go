package vaults

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"slices"

	"github.com/dlebee/credential-vault/core/ports/unlockchoice"
)

// The primary method and choosing another for one request.
//
// The app asks one method, not a menu: the installation's primary method
// (Touch ID unless the person picks another). For one request the person
// (or a paired app over MCP) may choose another registered method in the
// rule, such as a security key when Touch ID cannot be used. Neither ever
// changes the rule: K stays, every slot it needs is still asked, and a
// cancel still ends the request. When the chosen or primary method cannot
// answer, the request fails with ErrChosenMethod instead of trying another
// on its own; the person picks the backup.

// ErrNotInRule means a chosen method is not one of the rule's methods.
var ErrNotInRule = errors.New("not in the unlock rule")

// ErrChosenMethod means the primary or chosen method did not answer
// (cancelled, not there, or retired). It wraps ErrRuleNotMet and the
// method's own error. Another method can be chosen for the request.
var ErrChosenMethod = errors.New("the chosen unlock method did not answer")

// WithMethod chooses the unlock method (a method id) to ask for this
// request instead of the primary. "" leaves the primary. It is
// unlockchoice.With.
func WithMethod(ctx context.Context, id string) context.Context { return unlockchoice.With(ctx, id) }

// ChosenMethod returns the method chosen for the request, or "".
func ChosenMethod(ctx context.Context) string { return unlockchoice.From(ctx) }

// AuditPrimarySet records a new primary method: field id ("" for none).
const AuditPrimarySet = "unlock.primary-set"

func inSlots(slots [][]string, id string) bool {
	if id == "" {
		return false
	}
	for _, s := range slots {
		if slices.Contains(s, id) {
			return true
		}
	}
	return false
}

// askFor is how the rule is asked for a request: the chosen method, else
// the primary, else the rule's order. A chosen method outside the rule is
// an error before any prompt.
func (m *Manager) askFor(ctx context.Context, id *identityDisk) (ruleAsk, error) {
	if !id.ruled() {
		return ruleAsk{}, nil
	}
	slots := id.Rule.methodIDs()
	if c := ChosenMethod(ctx); c != "" {
		if !inSlots(slots, c) {
			return ruleAsk{}, fmt.Errorf("vaults: unlock method %q: %w", c, ErrNotInRule)
		}
		return ruleAsk{only: c, preferred: preferredKeyID(id)}, nil
	}
	if inSlots(slots, id.Primary) {
		return ruleAsk{only: id.Primary, preferred: preferredKeyID(id)}, nil
	}
	return ruleAsk{preferred: preferredKeyID(id)}, nil
}

// SetPrimary makes a method of the rule the one asked by default; "" goes
// back to the rule's order. It changes no rule, so it cannot weaken one,
// but it is approved (by the rule, as asked today) and audited, so nothing
// at an unlocked Mac changes it silently.
func (m *Manager) SetPrimary(ctx context.Context, reason, id string) error {
	// Changing who can open the vaults always asks for the key's PIN, even
	// if a PIN/UV auth token is held.
	ctx = fido2.WithFreshPIN(ctx)
	if err := m.ready(ctx); err != nil {
		return err
	}
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cur == nil {
		return fmt.Errorf("vaults: primary method: %w", ErrNoInstallation)
	}
	if !cur.ruled() {
		return errors.New("vaults: primary method: move to the unlock settings first")
	}
	if id != "" && !inSlots(cur.Rule.methodIDs(), id) {
		return fmt.Errorf("vaults: primary method %q: %w", id, ErrNotInRule)
	}
	if err := m.approve(ctx, "", reason); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if !sameInstallation(now, cur) {
		return errors.New("vaults: primary method: installation changed")
	}
	next := *now
	next.Primary = id
	if err := m.writeIdentity(&next); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditPrimarySet, map[string]string{"id": id})
}
