package prompt

import "context"

// ConfirmRequest shows what an approval is for, before an unlock method
// that cannot show it itself (a security key has no screen; the system
// passkey sheet shows only the site) is asked.
type ConfirmRequest struct {
	// Vault is the vault the action is for; empty when it is not for one.
	Vault string
	// Reason is the action, word for word as Touch ID would show it.
	Reason string
	// Method names the method that will be asked next, such as
	// "security key" or "iPhone passkey".
	Method string
}

// Validate reports whether the request can be shown.
func (r ConfirmRequest) Validate() error {
	if r.Vault != "" {
		if err := checkField(r.Vault, "vault"); err != nil {
			return err
		}
	}
	if err := checkField(r.Reason, "reason"); err != nil {
		return err
	}
	return checkField(r.Method, "method")
}

// Confirmer is the optional part of a Prompter that shows an approval's
// reason in a native window before a method that cannot show it. It
// returns nil when the person chose to continue and ErrCancelled when
// they did not. Continuing approves nothing by itself: the method is
// asked next.
type Confirmer interface {
	ConfirmApproval(ctx context.Context, req ConfirmRequest) error
}
