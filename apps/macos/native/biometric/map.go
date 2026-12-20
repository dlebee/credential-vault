package biometric

import (
	"context"
	"fmt"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// mapNative turns a LocalAuthentication outcome into the biometric port
// result. Context cancellation is an error, including when a deadline
// withdrew the dialog with LAContext.invalidate. A finished dialog with
// no approval is a Result and a nil error.
func mapNative(ctx context.Context, code int32, detail string) (port.Result, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", fmt.Errorf("biometric: approve: %w", err)
		}
	}
	switch code {
	case codeApproved:
		return port.Approved, nil
	case codeUserCancel:
		return port.Cancelled, nil
	case codeSystemCancel, codeAppCancel:
		// The dialog went away without a person dismissing it. The port
		// treats a withdrawn prompt as an error when the caller ended
		// the context; otherwise the machine produced no approval.
		return port.Cancelled, nil
	case codeUnavailable, codeLockout:
		return port.Unavailable, nil
	case codeWithdrawn:
		if ctx != nil && ctx.Err() != nil {
			return "", fmt.Errorf("biometric: approve: %w", ctx.Err())
		}
		return "", fmt.Errorf("biometric: approve: withdrawn")
	case codeFailed:
		return port.Cancelled, nil
	default:
		if detail == "" {
			detail = "evaluation failed"
		}
		return "", fmt.Errorf("biometric: approve: %s", detail)
	}
}
