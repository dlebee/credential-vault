package biometric

import (
	"context"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// Checker reports whether Touch ID can be used now, without a prompt
// (LAContext.canEvaluatePolicy). It never shows a dialog.
type Checker struct{ native func() int32 }

// NewChecker returns the LocalAuthentication checker.
func NewChecker() port.Checker { return Checker{native: nativeAvailable} }

var _ port.Checker = Checker{}

// Availability implements core/ports/biometric.Checker.
func (c Checker) Availability(ctx context.Context) port.Availability {
	if ctx != nil && ctx.Err() != nil {
		return port.Unknown
	}
	if c.native == nil {
		return port.Unknown
	}
	return mapAvailable(c.native())
}

func mapAvailable(code int32) port.Availability {
	switch code {
	case codeApproved:
		return port.Available
	case codeUnavailable:
		return port.NotAvailable
	case codeLockout:
		return port.LockedOut
	default:
		return port.Unknown
	}
}
