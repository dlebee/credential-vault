// Package passkey is the port for a platform passkey with the WebAuthn PRF
// extension. A passkey gives a 32-byte secret that is stable for one
// credential and one salt, after the user approves with Face ID, Touch ID or
// the device password. The unlock method derives its sealing key from it.
//
// The passkey syncs through the user's iCloud Keychain. It is not bound to
// this Mac: that is a property of the platform, not of an implementation.
package passkey

import (
	"context"
	"errors"
)

// Passkey registers a credential and asks the user for PRF output. The
// output is returned to the caller and is never stored or logged here.
type Passkey interface {
	// Available returns nil when Register and Assert can show a sheet in
	// this build on this system. Otherwise it returns an error wrapping
	// [ErrUnavailable]. It never prompts.
	Available(ctx context.Context) error

	// Register creates a credential for rp and shows the system sheet.
	// The error is [ErrNoPRF] when the passkey provider returns no PRF
	// support, so a method is never enrolled that could not unlock.
	Register(ctx context.Context, rp, name string) (Credential, error)

	// Assert shows one sheet and returns one 32-byte output for each salt,
	// in order. One or two salts. A cancelled sheet is [ErrNotApproved].
	// A different credential or provider that gives no PRF is [ErrNoPRF].
	Assert(ctx context.Context, cred Credential, salts [][]byte, reason string) ([][]byte, error)
}

// Credential names a registered passkey. It holds no secret: the credential
// id is public data the relying party would also see.
type Credential struct {
	ID []byte
	RP string
}

// OutputLen is the length of every PRF output.
const OutputLen = 32

var (
	// ErrNotApproved means the user cancelled the sheet, or it timed out.
	ErrNotApproved = errors.New("passkey: not approved")
	// ErrUnavailable means this build or system cannot use passkeys: macOS
	// before 15, or a build without the associated-domains entitlement.
	ErrUnavailable = errors.New("passkey: not available in this build")
	// ErrNoPRF means the passkey or the way it was reached gave no PRF output.
	ErrNoPRF = errors.New("passkey: no PRF output")
)
