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
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// evaluator is the native Touch ID call. Tests substitute a fake.
type evaluator interface {
	evaluate(ctx context.Context, reason string) (code int32, detail string, err error)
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

	code, detail, err := a.native.evaluate(ctx, req.Reason)
	if err != nil {
		if ctx.Err() != nil {
			return "", fmt.Errorf("biometric: approve: %w", ctx.Err())
		}
		return "", err
	}
	return mapNative(ctx, code, detail)
}
