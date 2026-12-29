package engine

import (
	"context"
	"errors"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
)

// errBridgeRead is what a plugin hears when a bridge's error is not one the
// bridge worded for it.
var errBridgeRead = errors.New("the secret could not be read")

// bridgeHint is the secure prompt's own line in the empty field while a
// bridge is on.
func (e *Engine) bridgeHint() string {
	if e.secrets == nil || !e.secrets.On() {
		return ""
	}
	return "Paste it, or a " + e.secrets.Name() + " secret reference"
}

// throughBridge turns what the person gave in the secure prompt into the
// secret. Anything but a password manager's reference is the secret itself.
// For a reference the person approves that one read, named in the app's own
// words, and the bridge then reads it. The plugin sees neither the
// reference nor the value; via is the password manager's name for the log.
//
// value is wiped when it was a reference. The caller wipes what comes back.
func (e *Engine) throughBridge(ctx context.Context, vault, who string, value []byte) (secret []byte, via string, err error) {
	b := e.secrets
	if b == nil || !b.IsRef(value) {
		return value, "", nil
	}
	defer wipe(value)
	if !b.On() {
		// Saved as it is, the reference would only fail later as a token.
		return nil, b.Name(), errors.New("that is a " + b.Name() + " secret reference, and " + b.Name() + " is off in Settings → Integrations")
	}
	ref, err := b.Parse(value)
	if err != nil {
		return nil, b.Name(), err
	}
	from := " from the " + b.Name() + " vault “" + ref.Vault + "”"
	if ref.Account != "" {
		from += " of " + ref.Account
	}
	reason := "Read “" + ref.Field + "” of “" + ref.Item + "”" + from + " and give it to " + who + " in vault " + vault
	if utf8.RuneCountInString(reason) > biometric.MaxReasonLen {
		// A cut sentence would not name what is read.
		return nil, b.Name(), errors.New("that " + b.Name() + " reference is too long to name in the approval: use the IDs of its vault, item and field")
	}
	if err := e.Approve(ctx, vault, reason); err != nil {
		return nil, b.Name(), err
	}
	// The vault may have been locked, or its log damaged, while the prompts
	// were up: nothing is read then.
	if e.session(vault) == nil {
		return nil, b.Name(), errors.New("vault is locked")
	}
	if err := e.logHealthy(vault); err != nil {
		return nil, b.Name(), errors.New(logDamagedText)
	}
	secret, err = b.Read(ctx, ref)
	if err != nil {
		wipe(secret)
		if ctx.Err() == nil && !errors.Is(err, secretbridge.ErrRead) {
			err = errBridgeRead
		}
		return nil, b.Name(), err
	}
	return secret, b.Name(), nil
}
