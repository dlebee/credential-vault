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

// Kind is what a plugin said it wants; empty is any secret.
type Kind string

// SSHPrivateKey is an SSH private key, read in OpenSSH's own format.
const SSHPrivateKey Kind = "ssh-private-key"

// Account is one account of the password manager.
type Account struct {
	// ID is what the bridge reads with. Name and Detail (such as an email
	// address) are for the person.
	ID, Name, Detail string
}

// Item is one item the person may pick. Name, Vault and Kind are the
// password manager's words, and in a shared vault someone else's: the caller
// makes them safe to show. ID and VaultID are what is read.
type Item struct {
	ID, VaultID       string
	Name, Vault, Kind string
	// SSHKey is an item made for an SSH key: with SSHPrivateKey, ReadItem
	// reads its private key and nothing else of it.
	SSHKey bool
}

// Field is one field of an item that holds a secret, or one of its files. Its
// names are someone else's words, as in Item.
type Field struct {
	Name, Section string
	File          bool
	Size          int64 // of a file, in bytes; 0 when it is not known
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
	// Pick starts the choosing of one secret in the app's windows. The
	// person's answer to the password manager's own question may count until
	// Close, or the end of ctx.
	Pick(ctx context.Context) Pick
}

// Pick is one choice of one secret: it is not used for another, nor by two
// goroutines at once.
type Pick interface {
	// Accounts returns the accounts to pick from: only the one in Settings
	// when that is set, and none when the password manager names none.
	Accounts(ctx context.Context) ([]Account, error)
	// Items lists what the person may pick in account, sorted by name. It
	// reads no secret. With SSHPrivateKey, SSH keys come first, then
	// documents.
	Items(ctx context.Context, account Account, want Kind) ([]Item, error)
	// ReadItem returns the secret of an item from Items. The caller has the
	// person's approval for it, and wipes the bytes after use. The secret is
	// a field or a file. When the item has several, choose says which one by
	// its index; an error of choose comes back as it is. With SSHPrivateKey
	// it does not ask when only one looks like a key. Other errors are as in
	// Read.
	ReadItem(ctx context.Context, account Account, item Item, want Kind, choose func(context.Context, []Field) (int, error)) ([]byte, error)

	// Close ends the choice, with all the bridge started for it.
	Close()
}

// ErrRead is wrapped by the errors Read words itself: they name no item, no
// account and nothing the password manager printed.
var ErrRead = errors.New("secret not read")

// Error is a Read failure in the bridge's own words.
type Error string

func (e Error) Error() string { return string(e) }

// Unwrap makes errors.Is(err, ErrRead) true.
func (e Error) Unwrap() error { return ErrRead }
