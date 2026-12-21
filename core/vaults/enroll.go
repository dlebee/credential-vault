package vaults

import (
	"context"
	"errors"
	"fmt"
	"slices"
)

// Enroller is the optional part of a [Method] that registers a new one for
// the installation (a security key, a passkey). A method that is only ever
// created at setup (Touch ID) does not have it. The shared flow around it,
// [Manager.EnrollMethod] and [Manager.AddToRule], is the same for every kind:
// a method brings only Available and Enroll.
type Enroller interface {
	Method
	// Available says, without a prompt, whether this build and Mac can
	// register one now. A non-nil error is the reason to show.
	Available(ctx context.Context) error
	// Enroll registers one under id. It may show the method's own prompt.
	Enroll(ctx context.Context, id, label string) (MethodRecord, error)
}

// ErrMethodSecretChanged is wrapped with sealer.ErrKeyInvalidated when a
// method answers but its secret is no longer the one that sealed a share
// (a passkey that gave other bytes). Screens use it to avoid saying the
// fingerprints changed, which is the other cause of ErrKeyInvalidated.
var ErrMethodSecretChanged = errors.New("the method answered, but its secret is not the one that was sealed")

// AuditMethodAdded records a method registered for the installation: fields
// id, kind.
const AuditMethodAdded = "unlock.method-added"

// EnrollableKinds reports, per kind this build can register, "" when one can
// be registered now or the reason it cannot. It asks nothing and shows no
// prompt. Kinds this app has no registration for are left out.
func (m *Manager) EnrollableKinds(ctx context.Context) map[string]string {
	out := map[string]string{}
	for k, impl := range m.methods() {
		e, ok := impl.(Enroller)
		if !ok {
			continue
		}
		if err := e.Available(ctx); err != nil {
			out[k] = err.Error()
		} else {
			out[k] = ""
		}
	}
	return out
}

// EnrollMethod registers a new method of kind for the installation, under a
// new id. The method is global: it is not tied to a vault and opens nothing
// by itself. It only takes part in opening vaults once [Manager.AddToRule]
// puts it in the rule, and that call needs the current rule.
func (m *Manager) EnrollMethod(ctx context.Context, kind, id, label string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	e, ok := m.methods()[kind].(Enroller)
	if !ok {
		return fmt.Errorf("vaults: %q cannot be registered on this Mac", kind)
	}
	if err := m.checkNewMethod(id); err != nil {
		return err
	}
	rec, err := e.Enroll(ctx, id, label)
	if err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// The prompt took time: look again before writing.
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if err := checkNewMethodIn(cur, id); err != nil {
		return err
	}
	next := *cur
	next.Methods = append(append([]MethodRecord(nil), cur.Methods...), rec)
	if err := m.writeIdentity(&next); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditMethodAdded, map[string]string{"id": id, "kind": kind})
}

func (m *Manager) checkNewMethod(id string) error {
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	return checkNewMethodIn(cur, id)
}

func checkNewMethodIn(cur *identityDisk, id string) error {
	if cur == nil {
		return fmt.Errorf("vaults: unlock method: %w", ErrNoInstallation)
	}
	if !cur.ruled() {
		return errors.New("vaults: unlock method: move to the unlock settings first")
	}
	if id == "" {
		return errors.New("vaults: unlock method: an id is required")
	}
	for _, r := range cur.Methods {
		if r.ID == id {
			return fmt.Errorf("vaults: unlock method: a method called %q already exists", id)
		}
	}
	return nil
}

// AddToRule makes a registered method one more way to meet the rule, as a
// second option of the first slot: either one opens the master key. It only
// accepts the simple rule (any 1 of 1 slot) so it can never weaken a rule
// that asks for several methods at once; richer rules go through
// [Manager.SetUnlockRule]. The current rule must open the master key first.
func (m *Manager) AddToRule(ctx context.Context, reason, id string) error {
	return m.changeSlots(ctx, reason, id, func(slots [][]string) ([][]string, error) {
		if slices.Contains(slots[0], id) {
			return nil, fmt.Errorf("vaults: unlock rule: %q is already in the rule", id)
		}
		return [][]string{append(slices.Clone(slots[0]), id)}, nil
	})
}

// RemoveFromRule takes a method out of the simple rule. The method stays
// registered. The rule must keep at least one method, and the recovery code
// is not part of the rule: it keeps working.
func (m *Manager) RemoveFromRule(ctx context.Context, reason, id string) error {
	return m.changeSlots(ctx, reason, id, func(slots [][]string) ([][]string, error) {
		i := slices.Index(slots[0], id)
		if i < 0 {
			return nil, fmt.Errorf("vaults: unlock rule: %q is not in the rule", id)
		}
		if len(slots[0]) == 1 {
			return nil, errors.New("vaults: unlock rule: the rule must keep at least one method")
		}
		return [][]string{slices.Delete(slices.Clone(slots[0]), i, i+1)}, nil
	})
}

func (m *Manager) changeSlots(ctx context.Context, reason, id string, f func([][]string) ([][]string, error)) error {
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
		return fmt.Errorf("vaults: unlock rule: %w", ErrNoInstallation)
	}
	if !cur.ruled() {
		return errors.New("vaults: unlock rule: move to the unlock settings first")
	}
	if _, ok := findMethod(cur.Methods, id); !ok {
		return fmt.Errorf("vaults: unlock rule: no method called %q", id)
	}
	slots := cur.Rule.methodIDs()
	if cur.Rule.K != 1 || len(slots) != 1 {
		return errors.New("vaults: unlock rule: this rule asks for several methods; change it with the full rule editor")
	}
	next, err := f(slots)
	if err != nil {
		return err
	}
	return m.SetUnlockRule(ctx, reason, 1, next)
}
