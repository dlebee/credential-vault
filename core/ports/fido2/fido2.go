// Package fido2 is the port for FIDO2 security keys (YubiKey and others) used
// as an unlock method. A key holds one credential with the hmac-secret
// extension; for a 32-byte salt it returns a 32-byte secret that never leaves
// the key unless the user touches it (and enters the PIN, if one is set).
// A key is registered once for the whole installation; the app seals the
// installation's master key under its secret.
package fido2

import (
	"context"
	"errors"
)

// Credential names one credential on one key. It is public: storing it
// reveals nothing without the key.
type Credential struct {
	// ID is the credential id the key issued.
	ID []byte
	// UV is true when the key had a PIN at enrolment. The secret differs
	// with and without the PIN, so the app must use the PIN every time.
	UV bool
}

// PINFunc asks the user for the key's PIN. retries is how many attempts the
// key has left before it blocks. Return an error to give up.
type PINFunc func(ctx context.Context, retries int) (string, error)

// SaltLen is the length of a salt and of a secret.
const SaltLen = 32

var (
	// ErrDeclined means the person declined on the key (it answered that the
	// operation was denied), as opposed to not answering in time.
	ErrDeclined = errors.New("fido2: declined on the security key")
	// ErrAlreadyRegistered means every plugged-in key already holds one of
	// the credentials it was asked to leave out: that key is already added.
	ErrAlreadyRegistered = errors.New("fido2: this key is already added")
	// ErrNoKey means no security key is plugged in.
	ErrNoKey = errors.New("fido2: no security key found")
	// ErrNoCredential means keys are plugged in, none holds this credential
	// (a different key, or the credential was deleted by a reset).
	ErrNoCredential = errors.New("fido2: no plugged-in key has this credential")
	// ErrNotTouched means the user did not touch the key in time, or
	// cancelled.
	ErrNotTouched = errors.New("fido2: the key was not touched")
	// ErrNoHMACSecret means the key cannot do what the app needs: it is not
	// a FIDO2 key (a U2F-only key), or it does not offer hmac-secret.
	ErrNoHMACSecret = errors.New("fido2: this key does not support hmac-secret")
	// ErrPINNeeded means the key needs a PIN and no PINFunc was given.
	ErrPINNeeded = errors.New("fido2: the key needs a PIN")
	// ErrPINInvalid means the PIN was wrong and the user gave up.
	ErrPINInvalid = errors.New("fido2: wrong PIN")
	// ErrPINAuthBlocked means too many wrong PINs in a row for now: unplug
	// the key, plug it in again, and try once more.
	ErrPINAuthBlocked = errors.New("fido2: too many wrong PINs; unplug the key and plug it in again")
	// ErrPINBlocked means the key blocked its PIN after too many wrong
	// tries. Only a reset of the key (which erases its credentials) helps.
	ErrPINBlocked = errors.New("fido2: the key's PIN is blocked")
)

// Token talks to the plugged-in security keys.
type Token interface {
	// Present reports whether at least one key is plugged in. It never
	// prompts and returns quickly.
	Present(ctx context.Context) bool
	// Enroll registers one new credential for rpID on a key. It needs a
	// touch, and the PIN when the key has one (ask).
	Enroll(ctx context.Context, rpID string, ask PINFunc) (Credential, error)
	// Secret returns HMAC(credRandom, salt), 32 bytes, in one touch. It
	// tries every plugged-in key until one holds c, without touching the
	// others. It needs a touch, and the PIN when c.UV is set (ask).
	Secret(ctx context.Context, rpID string, c Credential, ask PINFunc, salt []byte) ([]byte, error)
}

// Excluder is a Token that can register a key while leaving out keys that
// already hold one of the given credentials (a key registered before). With
// several keys plugged in it uses one that holds none of them.
type Excluder interface {
	EnrollExcluding(ctx context.Context, rpID string, ask PINFunc, exclude []Credential) (Credential, error)
	// PresentOther reports, without a prompt or a confirmation, whether a
	// plugged-in key holds none of the credentials: a key that could be
	// registered now.
	PresentOther(ctx context.Context, rpID string, exclude []Credential) bool
}

// Warmer is a Token that can say, without a prompt, whether the plugged-in key
// holding a credential has a PIN/UV token held now, so an approval with it is a
// touch only. The key may still refuse the token (it expired); that falls back
// to its PIN.
type Warmer interface {
	Warm(ctx context.Context, rpID string, c Credential) bool
}

type keyNameKey struct{}

// WithKeyName tells a PIN function which key it is asking for (the name the
// person gave it), so the PIN window can name it when several keys are
// plugged in.
func WithKeyName(ctx context.Context, name string) context.Context {
	return context.WithValue(ctx, keyNameKey{}, name)
}

// KeyName is the name given with [WithKeyName], or "".
func KeyName(ctx context.Context) string {
	n, _ := ctx.Value(keyNameKey{}).(string)
	return n
}

type keyRoleKey struct{}

// Roles of the key a PIN is asked for.
const (
	RoleCurrent = "current" // a key already added, approving or unlocking
	RoleBackup  = "backup"  // the setup wizard's backup key, next to the first
	RoleNew     = "new"     // a new key added later from Unlock methods
)

// WithKeyRole says which key a PIN is for: [RoleCurrent] or [RoleBackup].
func WithKeyRole(ctx context.Context, role string) context.Context {
	return context.WithValue(ctx, keyRoleKey{}, role)
}

// KeyRole is the role given with [WithKeyRole], or "".
func KeyRole(ctx context.Context) string {
	r, _ := ctx.Value(keyRoleKey{}).(string)
	return r
}

type reasonKey struct{}

// WithReason carries who is asking and why (the approval's reason), so a PIN
// window can show it instead of a separate confirmation window.
func WithReason(ctx context.Context, reason string) context.Context {
	return context.WithValue(ctx, reasonKey{}, reason)
}

// Reason is the text given with [WithReason], or "".
func Reason(ctx context.Context) string {
	r, _ := ctx.Value(reasonKey{}).(string)
	return r
}

type freshPINKey struct{}

// WithFreshPIN says this operation must ask for the PIN even if a PIN/UV auth
// token is held (changing who can open the vaults: adding or removing a key,
// the unlock rule, the default).
func WithFreshPIN(ctx context.Context) context.Context {
	return context.WithValue(ctx, freshPINKey{}, true)
}

// FreshPIN reports whether [WithFreshPIN] was set.
func FreshPIN(ctx context.Context) bool {
	f, _ := ctx.Value(freshPINKey{}).(bool)
	return f
}

// Clearer is a Token that holds PIN/UV auth tokens in memory. Clear wipes them
// (the vaults locked, or the installation was removed).
type Clearer interface {
	Clear()
}
