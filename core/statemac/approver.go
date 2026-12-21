package statemac

import (
	"context"
	"errors"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// Approver returns an approver that asks base while the state key is in
// memory, and otherwise unwraps the master key instead (one Touch ID
// prompt with the same reason), so the change that follows can be MACed.
// Before setup there is no master key and base is asked.
func (k *Keyring) Approver(base biometric.Approver) biometric.Approver {
	return &keyApprover{k: k, base: base}
}

type keyApprover struct {
	k    *Keyring
	base biometric.Approver
}

func (a *keyApprover) Approve(ctx context.Context, req biometric.Request) (biometric.Result, error) {
	if a.k.HasKey() {
		return a.base.Approve(ctx, req)
	}
	a.k.mu.Lock()
	fn := a.k.unlocker
	a.k.mu.Unlock()
	if fn == nil {
		return a.base.Approve(ctx, req)
	}
	if err := req.Validate(); err != nil {
		return "", err
	}
	err := fn(ctx, req.Reason)
	switch {
	case err == nil:
		return biometric.Approved, nil
	case ctx.Err() != nil:
		// Withdrawn: an error, even when a method reported it as a
		// decline on the way out.
		return "", ctx.Err()
	case errors.Is(err, ErrNoInstallation):
		return a.base.Approve(ctx, req)
	case errors.Is(err, sealer.ErrNotApproved):
		return biometric.Cancelled, nil
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "", err
	default:
		return "", err
	}
}
