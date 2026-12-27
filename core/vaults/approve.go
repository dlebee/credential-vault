package vaults

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/statemac"
)

// ApprovalConfirm shows what an approval is for (vault may be empty, reason
// word for word, method the human name of the method asked next) and
// returns nil when the person chose to continue. A cancel must wrap
// sealer.ErrNotApproved. Continuing approves nothing by itself.
type ApprovalConfirm func(ctx context.Context, vault, reason, method string) error

// Approval semantics, once the installation uses the unlock rule:
//
//   - An action is approved by meeting the current unlock rule, the same
//     methods and the same K as opening the vaults: the person proves the
//     rule now, with the action's reason in front of them. Approving is
//     never weaker than unlocking, so a second factor the person chose
//     also guards rules, installs, host access and pairing.
//   - The rule is only as good as the file that states it. identity.json
//     and the key files are plain files of the user, so once the state key
//     is in memory the rebuilt key must give that same state key, and the
//     rule must match the record made with it (rulerecord.go). A file that
//     opens another key, or states a rule the app did not record, approves
//     nothing: the result is Unavailable and the refusal is audited. While
//     no state key is in memory, the approval that follows is what loads
//     it (see core/statemac).
//   - The proof is cryptographic: each method unwraps its share and the
//     rebuilt key must match the installation's check. A method that only
//     answers "yes" cannot approve. The rebuilt master key is wiped at
//     once; approving does not unlock vaults or change any file (but for
//     the first rule record of an installation that had none).
//   - A method whose own prompt cannot show the reason (a security key, a
//     passkey) is preceded by a native confirmation that shows it. Without
//     a confirmation window such a method does not take part in approvals
//     (it still unlocks).
//   - The recovery code never approves actions: it is not part of the rule.
//   - A decline ends the request: once the person cancels any prompt (the
//     Touch ID sheet, a confirmation, a key touch, a passkey sheet), no
//     later method is asked and the result is Cancelled. Only methods that
//     cannot answer at all (no Touch ID on this Mac, a key not plugged in,
//     no confirmation window) are skipped, which no one chose.
//   - The rule is read again after the prompts: if it changed meanwhile,
//     the approval is refused (Unavailable) rather than granted under the
//     old rule.
//   - Each approval is audited with its target vault and the methods that
//     answered; an approval that cannot be audited is refused.
//   - Before the move to the rule format, Touch ID approves, as before,
//     until the first approval that opens the master key. From then on a
//     file in that format is checked like any other (same key, the rule
//     the app holds it to). Once this Manager has seen the rule format it
//     never falls back: an identity.json that is gone or back in the
//     earlier format (other than by DestroyAll) refuses approvals.
//   - An installation whose settings have not been confirmed yet (see
//     ErrNeedsTrust) approves nothing but that confirmation.
//
// Results: Approved when the rule is met; Cancelled when it is not and a
// method was declined; Unavailable when it is not and no method could be
// asked (gone, changed, or not shown). A withdrawn context is an error.

// ruleApprover is the Manager's biometric.Approver.
type ruleApprover struct{ m *Manager }

// Approver returns the installation's approver: the unlock rule once the
// installation uses it, Touch ID before. Every approval in the app goes
// through it.
func (m *Manager) Approver() biometric.Approver { return m.approver }

func (a ruleApprover) Approve(ctx context.Context, req biometric.Request) (biometric.Result, error) {
	m := a.m
	if ctx == nil {
		return "", errors.New("vaults: approval: nil context")
	}
	if err := req.Validate(); err != nil {
		return "", err
	}
	m.mu.Lock()
	id, err := loadIdentity(m.root)
	m.mu.Unlock()
	if err != nil {
		return "", err
	}
	if id == nil || !id.ruled() {
		if m.ruledSeen.Load() {
			return biometric.Unavailable, nil
		}
		m.mu.Lock()
		held := m.rulePin != nil
		m.mu.Unlock()
		// Touch ID alone answers only for an installation in the format
		// before rules that this app has opened no key for yet. Once a
		// state key is in memory or a rule is held to, a file in that
		// format goes through the same checks as any other: the key it
		// opens must be the one in use and it must be what the app holds
		// identity.json to. Otherwise putting such a file in place would
		// turn every approval into one Touch ID touch.
		if !held && !m.keys.HasKey() {
			if m.touchApprover == nil {
				return biometric.Unavailable, nil
			}
			return m.touchApprover.Approve(ctx, req)
		}
		if id == nil {
			// The installation this app opened a key for is gone.
			return biometric.Unavailable, nil
		}
	} else {
		m.ruledSeen.Store(true)
	}
	master, used, err := m.approveMaster(ctx, id, req.Vault, req.Reason)
	if err == nil {
		same, known := m.keys.Matches(master)
		wipe(master)
		if known {
			// identity.json and its key files carry nothing that vouches
			// for them, so meeting the rule they describe proves nothing
			// by itself. The key they open must be the one already in
			// use, and the rule must be the one the app recorded.
			if !same {
				m.noteApproval(installLog, req.Vault, "approve", errOtherKey)
				return biometric.Unavailable, nil
			}
			if err := m.checkRule(id); err != nil {
				if statemac.IsRefused(err) {
					return biometric.Unavailable, nil
				}
				return "", err
			}
		}
		m.mu.Lock()
		now, lerr := loadIdentity(m.root)
		m.mu.Unlock()
		if lerr != nil {
			return "", lerr
		}
		if !sameInstallation(now, id) {
			return biometric.Unavailable, nil
		}
		if err := m.auditApproved(req.Vault, used); err != nil {
			return "", err
		}
		return biometric.Approved, nil
	}
	if cerr := ctx.Err(); cerr != nil {
		return "", cerr
	}
	switch {
	case errors.Is(err, ErrRuleNotMet) && errors.Is(err, sealer.ErrNotApproved):
		return biometric.Cancelled, nil
	case errors.Is(err, ErrRuleNotMet):
		return biometric.Unavailable, nil
	case !id.ruled() && errors.Is(err, sealer.ErrNotApproved):
		return biometric.Cancelled, nil
	case !id.ruled() && (unavailable(err) || errors.Is(err, sealer.ErrKeyInvalidated)):
		return biometric.Unavailable, nil
	}
	return "", err
}

// approveMaster rebuilds the master key with the rule's methods for an
// approval: like unwrapMaster, but a method that cannot show the reason
// is confirmed first. The caller wipes the key.
func (m *Manager) approveMaster(ctx context.Context, id *identityDisk, vault, reason string) ([]byte, []string, error) {
	if !id.ruled() {
		master, err := m.unwrapMaster(ctx, id, reason)
		return master, []string{MethodTouchID}, err
	}
	impl := m.methods()
	for kind, meth := range impl {
		if !meth.Prompt().ShowsReason {
			impl[kind] = confirmFirst{Method: meth, confirm: m.confirm, vault: vault}
		}
	}
	ask, err := m.askFor(ctx, id)
	if err != nil {
		return nil, nil, err
	}
	ask.stopOnDecline = true
	return openRuleWith(ctx, impl, id.Methods, id.Rule, masterCheckLabel, id.Check, reason, ask)
}

// AuditApproved records an approval: fields vault (the action's target,
// "" when it is not for a vault) and methods (the method ids that
// answered). The reason is not recorded: callers audit their own action.
const AuditApproved = "unlock.approved"

func (m *Manager) auditApproved(vault string, used []string) error {
	return m.audit(installLog, "", AuditApproved, map[string]string{
		"vault":   vault,
		"methods": strings.Join(used, ","),
	})
}

// confirmFirst shows the approval's reason before its method is asked.
type confirmFirst struct {
	Method
	confirm ApprovalConfirm
	vault   string
}

// Warm passes the wrapped method's answer on, so approvals prefer a key that
// holds a live token.
func (c confirmFirst) Warm(ctx context.Context, rec MethodRecord) bool {
	w, ok := c.Method.(warmer)
	return ok && w.Warm(ctx, rec)
}

// canAnswer says, without a prompt, whether the method can answer now: this
// build has it, and a security key is plugged in.
func (c confirmFirst) canAnswer(ctx context.Context) error {
	if e, ok := c.Method.(Enroller); ok {
		if err := e.Available(ctx); err != nil {
			return err
		}
	}
	if r, ok := c.Method.(interface{ Reachable(context.Context) error }); ok {
		return r.Reachable(ctx)
	}
	return nil
}

func (c confirmFirst) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	// A security key with a PIN shows who asks and why in its PIN window (Cancel
	// there is the way to say no), so there is no separate confirmation first:
	// PIN, then touch. A key with no PIN has no window of its own: it keeps the
	// confirmation.
	if rec.Kind == MethodFIDO2 {
		if cred, err := parseSecurityKey(rec); err == nil && cred.UV {
			if err := c.canAnswer(ctx); err != nil {
				return nil, fmt.Errorf("%w: %w", sealer.ErrUnknownKey, err)
			}
			return c.Method.Unwrap(fido2.WithReason(ctx, reason), rec, sealed, reason)
		}
	}
	if c.confirm == nil {
		return nil, fmt.Errorf("%w: %s cannot show what it approves", sealer.ErrUnknownKey, rec.ID)
	}
	// A key that is not plugged in, or a passkey this build cannot use, is
	// skipped without asking the person to confirm for nothing.
	if err := c.canAnswer(ctx); err != nil {
		return nil, fmt.Errorf("%w: %w", sealer.ErrUnknownKey, err)
	}
	if err := c.confirm(ctx, c.vault, reason, kindName(map[string]Method{rec.Kind: c.Method}, rec.Kind)); err != nil {
		if errors.Is(err, sealer.ErrNotApproved) {
			return nil, err
		}
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("%w: %w", sealer.ErrNotApproved, cerr)
		}
		return nil, fmt.Errorf("%w: %w", sealer.ErrUnknownKey, err)
	}
	return c.Method.Unwrap(ctx, rec, sealed, reason)
}

// methodLabel is how a confirmation names a method.
func methodLabel(kind string) string { return kindName(nil, kind) }

// notBuiltNames name the kinds this build may lack, so a page can still say
// what is planned. A built method names itself (PromptOptions.Name).
var notBuiltNames = map[string]string{
	MethodTouchID:     "Touch ID",
	MethodMacPassword: "Mac password",
	MethodFIDO2:       "security key",
	MethodPasskey:     "iPhone passkey",
}

func kindName(impl map[string]Method, kind string) string {
	if meth, ok := impl[kind]; ok {
		if n := meth.Prompt().Name; n != "" {
			return n
		}
	}
	if n, ok := notBuiltNames[kind]; ok {
		return n
	}
	return kind
}

// MethodName is the name the app shows for a method kind, from the
// method's own implementation when this build has it.
func (m *Manager) MethodName(kind string) string { return kindName(m.methods(), kind) }
