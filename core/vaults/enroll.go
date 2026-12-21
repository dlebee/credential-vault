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
	for k, info := range m.EnrollableInfo(ctx) {
		out[k] = info.Reason
	}
	return out
}

// Unavailable is why a method cannot be added now, in plain words for the
// screen (Reason), with the underlying error kept for the details.
// NotBuilt means this build cannot offer the method at all, as opposed to
// "not right now" (plug in the key, no sensor on this Mac).
type Unavailable struct {
	Reason   string
	NotBuilt bool
	Err      error
}

func (u *Unavailable) Error() string {
	if u.Err != nil {
		return u.Err.Error()
	}
	return u.Reason
}

func (u *Unavailable) Unwrap() error { return u.Err }

func notAddable(reason string, notBuilt bool, err error) error {
	return &Unavailable{Reason: reason, NotBuilt: notBuilt, Err: err}
}

// EnrollInfo is whether a method kind can be added now. Reason is ""
// when it can; otherwise a short plain reason, with Detail the full one.
type EnrollInfo struct {
	Reason   string `json:"reason"`
	Detail   string `json:"detail,omitempty"`
	NotBuilt bool   `json:"notBuilt,omitempty"`
}

// EnrollableInfo is EnrollableKinds with plain reasons and details.
func (m *Manager) EnrollableInfo(ctx context.Context) map[string]EnrollInfo {
	out := map[string]EnrollInfo{}
	for k, impl := range m.methods() {
		e, ok := impl.(Enroller)
		if !ok {
			continue
		}
		err := e.Available(ctx)
		if err == nil {
			out[k] = EnrollInfo{}
			continue
		}
		info := EnrollInfo{Reason: "Can't be added right now", Detail: err.Error()}
		var u *Unavailable
		if errors.As(err, &u) {
			info.Reason, info.NotBuilt = u.Reason, u.NotBuilt
		}
		if info.NotBuilt {
			info.Reason = "Not available in this build"
		}
		out[k] = info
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
//
// Only the new method seals: the other options keep their sealed shares, so
// a spare security key or a passkey already in the rule is not asked again
// and need not be at hand.
func (m *Manager) AddToRule(ctx context.Context, reason, id string) error {
	return m.editSimpleRule(ctx, reason, id, true)
}

// RemoveFromRule takes a method out of the simple rule. The method stays
// registered. The rule must keep at least one method, and the recovery code
// is not part of the rule: it keeps working. The current rule must open the
// master key first; nothing is sealed again.
func (m *Manager) RemoveFromRule(ctx context.Context, reason, id string) error {
	return m.editSimpleRule(ctx, reason, id, false)
}

// editSimpleRule adds (add) or removes one option of the simple rule.
//
// With K=1 every share Shamir makes is the secret itself, so the slot's
// share is the master key: a new option seals the master key, and the other
// options' sealed shares stay valid as they are. The rule is checked on the
// same snapshot that is compared again before writing, so a rule changed
// meanwhile (another add, a stricter rule) makes this fail instead of being
// overwritten. identity.json is written in one step.
func (m *Manager) editSimpleRule(ctx context.Context, reason, id string, add bool) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: unlock rule: %w", err)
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
	rec, ok := findMethod(cur.Methods, id)
	if !ok {
		return fmt.Errorf("vaults: unlock rule: no method called %q", id)
	}
	from := cur.Rule.methodIDs()
	if cur.Rule.K != 1 || len(from) != 1 {
		return errors.New("vaults: unlock rule: this rule asks for several methods; change it with the full rule editor")
	}
	at := slices.Index(from[0], id)
	switch {
	case add && at >= 0:
		return fmt.Errorf("vaults: unlock rule: %q is already in the rule", id)
	case !add && at < 0:
		return fmt.Errorf("vaults: unlock rule: %q is not in the rule", id)
	case !add && len(from[0]) == 1:
		return errors.New("vaults: unlock rule: the rule must keep at least one method")
	}
	var impl Method
	if add {
		if impl, ok = m.methods()[rec.Kind]; !ok {
			return fmt.Errorf("vaults: unlock method kind %q is not built in", rec.Kind)
		}
	}

	saved := *cur
	master, _, err := m.approveMaster(ctx, &saved, "", reason)
	if err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}
	defer wipe(master)
	m.keepMaster(master)

	next := cloneRule(saved.Rule)
	opts := next.Slots[0].Options
	if add {
		sealed, err := impl.Wrap(ctx, rec, master)
		if err != nil {
			return fmt.Errorf("vaults: unlock rule: seal for %s: %w", id, err)
		}
		opts = append(opts, optionDisk{Method: id, Sealed: sealed})
	} else {
		opts = slices.Delete(opts, at, at+1)
	}
	next.Slots[0].Options = opts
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
		return errors.New("vaults: unlock rule: installation changed")
	}
	out := saved
	out.Rule = next
	out.StateMark = now.StateMark
	out.Primary = now.Primary
	if !inSlots(next.methodIDs(), out.Primary) {
		out.Primary = ""
	}
	if err := m.writeIdentity(&out); err != nil {
		return err
	}
	to := next.methodIDs()
	if !isTouchIDOnly(next.K, to) {
		m.dropBackup()
	}
	return m.audit(installLog, "", AuditUnlockRuleSet, map[string]string{
		"from": describeRule(saved.Rule.K, from),
		"to":   describeRule(next.K, to),
	})
}
