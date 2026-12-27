// Package sealer is the port for a biometric-gated sealing key.
//
// A Sealer creates keys that stay inside the implementation (the Secure
// Enclave on macOS, a software key in tests). Callers hold a KeyRef only.
// Wrap seals to the public key. Unwrap asks for a fresh biometric approval
// on every call.
package sealer

import (
	"context"
	"errors"
)

// Sealer wraps and unwraps secrets with a key that stays inside the
// implementation. Wrap uses the public key. Unwrap requires a fresh
// biometric approval for every call.
type Sealer interface {
	// CreateKey makes a key bound to the current biometric enrolment and
	// returns a reference with no secret key material. label is the vault
	// name later sent to the approver as Request.Vault. The reference
	// carries the new key's public key, taken from the key as it was just
	// made and not read back from where the sealer stores it. CreateKey
	// does not prompt.
	CreateKey(ctx context.Context, label string) (KeyRef, error)

	// Wrap seals plaintext to key.PublicKey. Approval is not required,
	// so nothing but the caller vouches for the key sealed to: a
	// reference without a public key is ErrNoPublicKey, and a key whose
	// stored public key is another one is ErrKeyMismatch.
	Wrap(ctx context.Context, key KeyRef, plaintext []byte) ([]byte, error)

	// Unwrap opens a blob from Wrap. It sends the approver one fresh
	// Request whose Vault is the key label and whose Reason is reason.
	// The blob is returned only when the approver answers Approved.
	// Any other outcome is ErrNotApproved. An enrolment change since
	// CreateKey is ErrKeyInvalidated. A reference this sealer does not
	// hold is ErrUnknownKey.
	Unwrap(ctx context.Context, key KeyRef, wrapped []byte, reason string) ([]byte, error)

	// Delete discards key. A later Wrap, Unwrap, or Delete of key is ErrUnknownKey.
	Delete(ctx context.Context, key KeyRef) error
}

// KeyRef names a key held by a Sealer. It contains no secret key material.
// Persist all of it; ID and Label are required to use the key again, and
// PublicKey to seal to it.
type KeyRef struct {
	// ID is an opaque identifier chosen by the sealer.
	ID string `json:"id"`
	// Label is the vault name passed to CreateKey.
	Label string `json:"label"`
	// PublicKey is the key's public key, base64, as CreateKey returned
	// it. The caller keeps it where it can vouch for it: where a sealer
	// stores its keys may be writable by other programs, and Wrap asks
	// nobody.
	PublicKey string `json:"publicKey,omitempty"`
}

// KeyProver is the optional part of a Sealer that can name a key's public
// key for a reference made before references carried one.
type KeyProver interface {
	// UnwrapKey is Unwrap that also returns the public key of the key
	// that opened the blob, base64. It is the key the approval just used,
	// from that same use, not a later read of the stored key.
	UnwrapKey(ctx context.Context, key KeyRef, wrapped []byte, reason string) (plaintext []byte, publicKey string, err error)
	// StoredPublicKey returns the public key the sealer has stored for
	// key, without a prompt. Nothing proves it: use it only where there
	// is no other source.
	StoredPublicKey(ctx context.Context, key KeyRef) (string, error)
}

// ErrNotApproved means Unwrap did not receive a fresh Approved result.
// A cancelled prompt and a timed-out prompt both return this error.
var ErrNotApproved = errors.New("sealer: biometric approval was not granted")

// ErrKeyInvalidated means the key is permanently unusable because biometric
// enrolment changed after CreateKey. Delete still removes the reference.
var ErrKeyInvalidated = errors.New("sealer: key invalidated because biometric enrolment changed")

// ErrUnknownKey means the sealer holds no key for that reference.
var ErrUnknownKey = errors.New("sealer: unknown key")

// ErrNoPublicKey means Wrap was given a reference without a public key.
var ErrNoPublicKey = errors.New("sealer: the key reference has no public key to seal to")

// ErrKeyMismatch means the public key stored for the key is not the one in
// the reference: the stored key was changed after the reference was made.
// Nothing is sealed.
var ErrKeyMismatch = errors.New("sealer: the stored key is not the one this reference was made for")

// ErrNoBiometry means this Mac cannot use Touch ID right now: it has no
// sensor (or none paired, such as a Magic Keyboard without Touch ID), or no
// fingerprint is enrolled. It is only returned for those causes: a
// cancelled prompt stays ErrNotApproved, and an enclave failure is
// ErrEnclave. CreateKey and Unwrap can return it; nothing was changed.
var ErrNoBiometry = errors.New("sealer: Touch ID is not available on this Mac")

// ErrEnclave wraps any other failure the Secure Enclave or the OS reported
// (no Secure Enclave, a key that could not be made or loaded). The wrapped
// text carries the OS detail.
var ErrEnclave = errors.New("sealer: the Secure Enclave reported an error")

// PasswordKeys is the optional part of a Sealer that makes keys approved
// with the Mac's login password instead of Touch ID (the "macpassword"
// unlock method). The keys it makes are used through the same Sealer: Wrap
// needs no approval, Unwrap shows the system sheet, which asks for the
// login password and shows the reason, and Delete removes the key. They
// are not bound to the fingerprints. A sealer without this part has
// no Mac password method.
type PasswordKeys interface {
	// PasswordAvailable reports, without a prompt, whether a password key
	// can be made and used now. A non-nil error is the reason to show;
	// ErrNoPassword when this Mac has no login password.
	PasswordAvailable(ctx context.Context) error
	// CreatePasswordKey is CreateKey for a key approved with the login
	// password. It does not prompt.
	CreatePasswordKey(ctx context.Context, label string) (KeyRef, error)
}

// ErrNoPassword means this Mac has no login password, so a password key
// can be neither made nor approved.
var ErrNoPassword = errors.New("sealer: this Mac has no login password")
