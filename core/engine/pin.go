package engine

import (
	"context"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

// pinReason is the line the PIN window shows under its heading.
const pinReason = "Credential Vault needs it to use your security key."

// pinFromPrompt turns the native secure prompt into a security key's PIN
// function. The PIN is typed in a native window with secure keyboard entry,
// never in the web view, and goes straight to the key. A PIN the key could
// not accept (FIDO2 asks for 4 to 63 bytes, at least 4 characters) is
// refused here, without spending one of the key's tries. A cancel is
// reported as the key needing a PIN, so the method counts as not approved.
func pinFromPrompt(a prompt.PINAsker) fido2.PINFunc {
	return func(ctx context.Context, retries int) (string, error) {
		reason := pinReason
		// Several keys can be plugged in, and adding a backup asks two PINs:
		// say whose PIN this is.
		n := fido2.KeyName(ctx)
		q := ""
		if n != "" {
			q = " “" + n + "”"
		}
		asked := fido2.Reason(ctx)
		switch fido2.KeyRole(ctx) {
		case fido2.RoleCurrent:
			reason = "Enter the PIN of your current security key" + q + "."
		case fido2.RoleNew:
			reason = "Enter the PIN of your new security key" + q + "."
		case fido2.RoleBackup:
			reason = "Enter the PIN of your new backup key" + q + "."
		default:
			if n != "" {
				reason = "Credential Vault needs the PIN of your security key" + q + "."
			}
		}
		if asked != "" {
			// Who is asking and why, in the PIN window itself. With no
			// room for both lines, that is the one to keep.
			c, n := utf8.DecodeRuneInString(asked)
			asked = string(unicode.ToUpper(c)) + asked[n:]
			reason = asked + " — " + reason
			if utf8.RuneCountInString(reason) > prompt.MaxFieldLen {
				reason = asked
			}
		}
		b, err := a.AskPIN(ctx, prompt.PINRequest{Reason: reason, Retries: max(retries, 0)})
		defer wipeBytes(b)
		if err != nil {
			return "", fmt.Errorf("%w: %w", fido2.ErrPINNeeded, err)
		}
		if !utf8.Valid(b) || utf8.RuneCount(b) < 4 || len(b) > 63 {
			return "", fmt.Errorf("%w: a security key PIN has 4 to 63 characters", fido2.ErrPINInvalid)
		}
		return string(b), nil
	}
}

func wipeBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
