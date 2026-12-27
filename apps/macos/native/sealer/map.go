package sealer

import (
	"context"
	"fmt"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

func mapNativeErr(ctx context.Context, op string, code int32, detail string) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("sealer: %s: %w", op, err)
		}
	}
	switch code {
	case codeOK:
		return nil
	case codeUnknownKey:
		return port.ErrUnknownKey
	case codeNotApproved:
		if detail == "" {
			detail = "cancelled"
		}
		return fmt.Errorf("%w (%s)", port.ErrNotApproved, detail)
	case codeInvalidated:
		return port.ErrKeyInvalidated
	case codeKeyMismatch:
		return fmt.Errorf("%w (%s)", port.ErrKeyMismatch, op)
	case codeNoPublicKey:
		return fmt.Errorf("%w (%s)", port.ErrNoPublicKey, op)
	case codeWithdrawn:
		if ctx != nil && ctx.Err() != nil {
			return fmt.Errorf("sealer: %s: %w", op, ctx.Err())
		}
		return fmt.Errorf("%w (withdrawn)", port.ErrNotApproved)
	case codeNoBiometry:
		// Only no sensor, none paired or none enrolled (sealer.swift).
		if detail == "" {
			return fmt.Errorf("%w (%s)", port.ErrNoBiometry, op)
		}
		return fmt.Errorf("%w (%s: %s)", port.ErrNoBiometry, op, detail)
	case codeUnavailable:
		if detail == "" {
			detail = "Secure Enclave unavailable"
		}
		return fmt.Errorf("%w: %s: %s", port.ErrEnclave, op, detail)
	default:
		if detail == "" {
			detail = "native error"
		}
		return fmt.Errorf("sealer: %s: %s", op, detail)
	}
}
