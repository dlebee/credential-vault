package prompt

import (
	"context"
	"errors"
)

// PINRequest is one security-key PIN prompt.
type PINRequest struct {
	// Reason says what the PIN is for, such as "Unlock Credential Vault".
	Reason string
	// Retries is how many wrong PINs the key still accepts before it locks
	// its PIN; 0 when the key does not say.
	Retries int
}

// Validate reports whether the request can be shown.
func (r PINRequest) Validate() error {
	if err := checkField(r.Reason, "reason"); err != nil {
		return err
	}
	if r.Retries < 0 {
		return errors.New("prompt: retries is negative")
	}
	return nil
}

// PINAsker is the optional part of a Prompter that asks for a security
// key's PIN in a native window with secure keyboard entry. AskPIN returns
// ErrCancelled when the person dismisses it. The caller owns the returned
// slice and should wipe it once the key has used it. The PIN is never
// logged and never crosses the UI bridge.
type PINAsker interface {
	AskPIN(ctx context.Context, req PINRequest) ([]byte, error)
}
