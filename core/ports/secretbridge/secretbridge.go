// Package secretbridge is the port for a bridge that brings one secret from
// a password manager on this computer to a plugin that asked for one.
//
// A bridge belongs to an integration (Settings → Integrations) and does not
// exist without it. It never runs in a vault, and no plugin talks to it: a
// plugin asks the app for a secret, and the app asks the bridge after the
// person named the item and approved that one read.
package secretbridge

import (
	"context"
	"errors"
)

// Ref names one secret in the password manager. The person gives it in the
// app's own prompt; a plugin never sees it.
type Ref struct {
	// Vault, Item and Field are the names the approval shows.
	Vault, Item, Field string
	// Text is the whole reference, as the password manager writes it.
	Text string
	// Account is the account it is read from, or "" for the only one.
	Account string
}

// Bridge reads secrets from one password manager.
type Bridge interface {
	// Name is the password manager's name, such as "1Password".
	Name() string
	// On reports whether the person turned the integration on, and this
	// computer can use it.
	On() bool
	// IsRef reports whether value is a reference to a secret rather than a
	// secret. It answers the same whether or not the integration is on.
	IsRef(value []byte) bool
	// Parse checks a reference. Its errors never quote the value.
	Parse(value []byte) (Ref, error)
	// Read returns the secret ref names. The caller has the person's
	// approval for it, and wipes the bytes after use. An error that wraps
	// ErrRead has a text that is safe to show to a plugin.
	Read(ctx context.Context, ref Ref) ([]byte, error)
}

// ErrRead is wrapped by the errors Read words itself: they name no item, no
// account and nothing the password manager printed.
var ErrRead = errors.New("secret not read")

// Error is a Read failure in the bridge's own words.
type Error string

func (e Error) Error() string { return string(e) }

// Unwrap makes errors.Is(err, ErrRead) true.
func (e Error) Unwrap() error { return ErrRead }
