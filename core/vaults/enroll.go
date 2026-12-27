package vaults

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"slices"
	"strings"
	"time"
)

// Enroller is the optional part of a [Method] that registers a new one for
// the installation (a security key, a passkey). A method that is only ever
// created at setup (Touch ID) does not have it. The shared flow around it,
// [Manager.EnrollMethod] and [Manager.AddToRule], is the same for every kind:
// a method brings only Available and Enroll.
type Enroller interface {
	Method
	// Available says, without a prompt, whether this build and Mac can
	// register one. A non-nil error is the reason to show. A security key
	// that is not plugged in is not one: adding it waits for the key.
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
// "not right now" (no sensor on this Mac).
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
	// A kind at its limit cannot be added, whatever the method says.
	m.mu.Lock()
	cur, _ := loadIdentity(m.root)
	m.mu.Unlock()
	if cur != nil {
		for k, lim := range MaxPerKind {
			if _, ok := out[k]; ok && countKind(cur, k) >= lim {
				out[k] = EnrollInfo{Reason: "Up to 32 security keys", Detail: ErrTooManyMethods.Error()}
			}
		}
	}
	return out
}

// AddMethod registers a new method of kind and makes it one more way to meet
// the simple rule, in one flow with one write: the current rule is met first,
// the method registers itself, seals the master key, and only then
// identity.json changes. A step that fails or is cancelled (a context
// cancelled while a prompt or a key waits) leaves the existing methods and
// rule exactly as they were and stores nothing. Steps are reported to a
// [WithProgress] function.
func (m *Manager) AddMethod(ctx context.Context, reason, kind, id, label string) error {
	// Changing who can open the vaults always asks for the key's PIN, even
	// if a PIN/UV auth token is held.
	ctx = fido2.WithFreshPIN(ctx)
	if err := m.ready(ctx); err != nil {
		return err
	}
	if err := checkReason(reason); err != nil {
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}
	e, ok := m.methods()[kind].(Enroller)
	if !ok {
		return fmt.Errorf("vaults: %q cannot be registered on this Mac", kind)
	}
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if err := checkNewMethodIn(withoutStaleRecords(cur, kind), id); err != nil {
		return err
	}
	if lim, ok := MaxPerKind[kind]; ok && countKind(cur, kind) >= lim {
		return ErrTooManyMethods
	}
	from := cur.Rule.methodIDs()
	if cur.Rule.K != 1 || len(from) != 1 {
		return errors.New("vaults: unlock rule: this rule asks for several methods; change it with the full rule editor")
	}
	ctx, forgetPIN := WithKeyPINMemo(withRegisteredKeys(ctx, cur.Methods))
	defer forgetPIN()

	saved := *cur
	var master []byte
	if err := stepped(ctx, StepApprove, func() error {
		var err error
		master, _, err = m.approveMaster(ctx, &saved, "", reason)
		if err != nil {
			m.noteApproval(installLog, "", "unlock-rule", err)
			return fmt.Errorf("vaults: unlock rule: %w", err)
		}
		return nil
	}); err != nil {
		return err
	}
	defer wipe(master)
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}

	// A security key: the current method approved; now wait for the person to
	// plug in the new key (a screen only).
	if kind == MethodFIDO2 {
		if err := awaitKey(ctx, StepSwap, m.secKeys, registeredKeys(ctx)); err != nil {
			return err
		}
	}
	var rec MethodRecord
	if err := stepped(ctx, StepRegister, func() error {
		var err error
		rec, err = e.Enroll(withRegisteredKeys(ctx, cur.Methods), id, label)
		return err
	}); err != nil {
		return err
	}
	rollback := func() { _ = m.methods()[kind].Forget(context.Background(), rec) }
	// The record was made here, from what the method just returned.
	if err := m.vouch(&rec); err != nil {
		rollback()
		return err
	}
	var sealed []byte
	if err := stepped(ctx, StepSeal, func() error {
		var err error
		sealed, err = m.methods()[kind].Wrap(ctx, rec, master)
		if err != nil {
			return fmt.Errorf("vaults: unlock rule: seal for %s: %w", id, err)
		}
		return nil
	}); err != nil {
		rollback()
		return err
	}

	next := cloneRule(saved.Rule)
	next.Slots[0].Options = append(next.Slots[0].Options, optionDisk{Method: id, Sealed: sealed})
	if err := next.validate(); err != nil {
		rollback()
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	now, err := loadIdentity(m.root)
	if err != nil {
		rollback()
		return err
	}
	if !sameInstallation(now, &saved) {
		rollback()
		return errors.New("vaults: unlock rule: installation changed")
	}
	now = withoutStaleRecords(now, kind)
	if err := checkNewMethodIn(now, id); err != nil {
		rollback()
		return err
	}
	out := saved
	rec.Added = m.now().UTC().Format(time.RFC3339)
	out.Methods = append(append([]MethodRecord(nil), now.Methods...), rec)
	out.Rule = next
	out.StateMark = now.StateMark
	out.Primary = now.Primary
	if err := m.writeIdentity(&out); err != nil {
		rollback()
		return err
	}
	if err := m.audit(installLog, "", AuditMethodAdded, map[string]string{"id": id, "kind": kind}); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditUnlockRuleSet, map[string]string{
		"from": describeRule(saved.Rule.K, from),
		"to":   describeRule(next.K, next.methodIDs()),
	})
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
	if err := m.checkLimit(kind); err != nil {
		return err
	}
	// The record is MACed with the state key, so that it cannot be changed
	// unnoticed between now and the day it is put in the rule. When the
	// key is not in memory, the unlock rule is asked for it first; no
	// record is written without one.
	if err := m.keys.Ensure(ctx, "Add "+kindName(m.methods(), kind)+" as an unlock method"); err != nil {
		return fmt.Errorf("vaults: unlock method: %w", err)
	}
	rec, err := e.Enroll(ctx, id, label)
	if err != nil {
		return err
	}
	if err := m.vouch(&rec); err != nil {
		_ = e.Forget(context.Background(), rec)
		return fmt.Errorf("vaults: unlock method: %w", err)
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
	if err := m.writeDetails(&next); err != nil {
		return err
	}
	return m.audit(installLog, "", AuditMethodAdded, map[string]string{"id": id, "kind": kind})
}

func (m *Manager) checkLimit(kind string) error {
	lim, ok := MaxPerKind[kind]
	if !ok {
		return nil
	}
	m.mu.Lock()
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cur != nil && countKind(cur, kind) >= lim {
		return ErrTooManyMethods
	}
	return nil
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

// MaxPerKind is a sanity ceiling on how many methods of a kind can be
// registered, not a product limit: a person can add as many security keys as
// they have, within what identity.json should hold.
var MaxPerKind = map[string]int{MethodFIDO2: 32}

// ErrTooManyMethods means the kind is at its limit.
var ErrTooManyMethods = errors.New("vaults: unlock method: up to 32 security keys")

func countKind(cur *identityDisk, kind string) int {
	n := 0
	for _, r := range cur.Methods {
		if r.Kind == kind {
			n++
		}
	}
	return n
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
	if !add {
		if err := checkDefaultRemoval(cur, id); err != nil {
			return err
		}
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
	if err := m.keepMaster(master, &saved); err != nil {
		m.noteApproval(installLog, "", "unlock-rule", err)
		return fmt.Errorf("vaults: unlock rule: %w", err)
	}

	next := cloneRule(saved.Rule)
	opts := next.Slots[0].Options
	if add {
		// The rule record says nothing about a method that is not in the
		// rule yet. Its own record must be the one this app wrote before
		// the master key is sealed for it.
		if err := m.checkRecord(rec); err != nil {
			return err
		}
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

// RenameMethod gives a registered method a new name (a security key's name
// in the list). It changes only the label in identity.json: no key, no
// rule, no approval.
func (m *Manager) RenameMethod(ctx context.Context, id, name string) error {
	if err := m.ready(ctx); err != nil {
		return err
	}
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 || strings.ContainsAny(name, "\x00\n\r") {
		return errors.New("vaults: unlock method: a name is 1 to 64 characters")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, err := loadIdentity(m.root)
	if err != nil {
		return err
	}
	if cur == nil || !cur.ruled() {
		return fmt.Errorf("vaults: unlock method: %w", ErrNoInstallation)
	}
	i := slices.IndexFunc(cur.Methods, func(r MethodRecord) bool { return r.ID == id })
	if i < 0 {
		return fmt.Errorf("vaults: unlock method: no method called %q", id)
	}
	next := *cur
	next.Methods = slices.Clone(cur.Methods)
	next.Methods[i].Key.Label = name
	return m.writeDetails(&next)
}

// RemoveMethod unregisters a method and takes it out of the simple rule in
// one write. The current rule is met first; the rule must keep at least one
// method. The key itself is forgotten (a security key's credential stays on
// the physical key, harmlessly).
func (m *Manager) RemoveMethod(ctx context.Context, reason, id string) error {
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
	cur, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return err
	}
	if cur == nil || !cur.ruled() {
		return fmt.Errorf("vaults: unlock rule: %w", ErrNoInstallation)
	}
	rec, ok := findMethod(cur.Methods, id)
	if !ok {
		return fmt.Errorf("vaults: unlock rule: no method called %q", id)
	}
	if err := checkKeyRemoval(cur, id); err != nil {
		return err
	}
	if err := checkDefaultRemoval(cur, id); err != nil {
		return err
	}
	from := cur.Rule.methodIDs()
	if cur.Rule.K != 1 || len(from) != 1 {
		return errors.New("vaults: unlock rule: this rule asks for several methods; change it with the full rule editor")
	}
	at := slices.Index(from[0], id)
	if at >= 0 && len(from[0]) == 1 {
		return errors.New("vaults: unlock rule: the rule must keep at least one method")
	}
	saved := *cur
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

	next := cloneRule(saved.Rule)
	if at >= 0 {
		next.Slots[0].Options = slices.Delete(next.Slots[0].Options, at, at+1)
	}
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
	out.Methods = slices.DeleteFunc(slices.Clone(now.Methods), func(r MethodRecord) bool { return r.ID == id })
	out.Rule = next
	out.StateMark = now.StateMark
	out.Primary = now.Primary
	out.PreferredKey = now.PreferredKey
	if !inSlots(next.methodIDs(), out.Primary) {
		out.Primary = ""
		if rec.Kind == MethodFIDO2 && now.Primary == id {
			// The default was this key: it stays the security keys.
			out.Primary = preferredKeyID(&out)
		}
	}
	if err := m.writeIdentity(&out); err != nil {
		return err
	}
	if impl, ok := m.methods()[rec.Kind]; ok {
		_ = impl.Forget(context.Background(), rec)
	}
	if !isTouchIDOnly(next.K, next.methodIDs()) {
		m.dropBackup()
	}
	return m.audit(installLog, "", AuditUnlockRuleSet, map[string]string{
		"from": describeRule(saved.Rule.K, from),
		"to":   describeRule(next.K, next.methodIDs()),
	})
}

// singleInstance kinds exist once per Mac: they keep their plain name and a
// record of one that is not in the rule (an older "stopped" one) is replaced,
// not numbered.
func singleInstance(kind string) bool { return kind == MethodTouchID || kind == MethodMacPassword }

// withoutStaleRecords returns the identity without records of a single-instance
// kind that are not in the rule (left by an older stop), so adding the kind again
// is a plain add with the plain id.
func withoutStaleRecords(id *identityDisk, kind string) *identityDisk {
	if !singleInstance(kind) {
		return id
	}
	inRule := id.Rule.methodIDs()
	out := *id
	out.Methods = slices.DeleteFunc(slices.Clone(id.Methods), func(r MethodRecord) bool {
		return r.Kind == kind && !inSlots(inRule, r.ID)
	})
	return &out
}
