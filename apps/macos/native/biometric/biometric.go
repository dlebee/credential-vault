// Package biometric is the macOS Touch ID approver for
// core/ports/biometric. The system dialog is biometry only: no passcode
// fallback. Request.Reason is shown unchanged.
//
// Build the Swift library first:
//
//	make -C apps/macos/native biometric
package biometric

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"strings"
	"sync"
	"unicode/utf8"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// evaluator is the native Touch ID call. Tests substitute a fake.
type evaluator interface {
	evaluate(ctx context.Context, reason string, allowPassword bool) (code int32, detail string, err error)
}

// Approver asks for Touch ID. Construct with New. Do not copy.
type Approver struct {
	native evaluator
	mu     sync.Mutex
}

// New returns a LocalAuthentication approver. The dialog is biometry
// only. One prompt is shown at a time.
func New() port.Approver {
	return &Approver{native: nativeEvaluator{}}
}

var _ port.Approver = (*Approver)(nil)

func newWith(native evaluator) *Approver {
	return &Approver{native: native}
}

// Approve implements core/ports/biometric.Approver.
func (a *Approver) Approve(ctx context.Context, req port.Request) (port.Result, error) {
	waiting.Notify()
	return a.approve(ctx, req, false)
}

// ApproveOrPassword is Approve when the installation's unlock methods
// (global, not per vault) include the Mac password: the dialog accepts Touch
// ID or the login password and shows a "Use Mac password" button. The reason
// gains a sentence saying so (see PasswordReason). It is not part of the
// port; the caller picks it from the global unlock methods.
func (a *Approver) ApproveOrPassword(ctx context.Context, req port.Request) (port.Result, error) {
	// Check the caller's text before adding ours, so an empty reason is
	// refused instead of becoming a prompt that only says "Touch ID or your
	// Mac password".
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("approve: %w", err)
	}
	req.Reason = PasswordReason(req.Reason)
	return a.approve(ctx, req, true)
}

// PasswordReason is the dialog text when the Mac password is allowed.
func PasswordReason(reason string) string {
	const note = "Touch ID or your Mac password."
	r := strings.TrimSpace(reason)
	var out string
	switch {
	case r == "":
		return reason
	case strings.HasSuffix(r, "."):
		out = r + " " + note
	case strings.HasSuffix(r, "?"), strings.HasSuffix(r, "!"), strings.HasSuffix(r, "…"), strings.HasSuffix(r, ":"):
		out = r + " " + note
	default:
		out = r + ". " + note
	}
	// The port limits the reason to MaxReasonLen characters and shows it
	// unchanged. If our sentence would push a valid reason over, leave the
	// reason alone: the password button still works.
	if utf8.RuneCountInString(out) > port.MaxReasonLen {
		return reason
	}
	return out
}

func (a *Approver) approve(ctx context.Context, req port.Request, allowPassword bool) (port.Result, error) {
	if a == nil {
		return "", errors.New("biometric: approve: nil approver")
	}
	if ctx == nil {
		return "", errors.New("biometric: approve: nil context")
	}
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("approve: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("biometric: approve: %w", err)
	}
	if a.native == nil {
		return "", errors.New("biometric: approve: no evaluator")
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("biometric: approve: %w", err)
	}

	code, detail, err := a.native.evaluate(ctx, req.Reason, allowPassword)
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("biometric: approve: %w", ctx.Err())
		}
		return "", err
	}
	return mapNative(ctx, code, detail)
}
