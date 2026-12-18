// Package keystore is the one interface each operating system implements:
// a hardware-backed key that only the user's biometrics can use.
//
// macOS: Secure Enclave + Touch ID (src/macos/enclave).
// Windows (later): TPM + Windows Hello.
// Everything else in cv is shared and only talks to this interface.
package keystore

import (
	"context"
	"errors"
)

// Key is a hardware key as stored on disk: an opaque handle only this
// machine's hardware can use, plus its P-256 public key (X9.63, 65 bytes).
type Key struct {
	Handle    []byte
	PublicKey []byte
}

// Store creates biometric-only keys and does ECDH with them.
type Store interface {
	// Name is shown to the user, for example "Touch ID".
	Name() string
	// Create makes a new key usable only with the current biometrics.
	// It must not prompt.
	Create() (*Key, error)
	// Agree prompts with reason, then returns the ECDH shared secret
	// between k and peer. The caller wipes the result.
	Agree(k *Key, peer []byte, reason string) ([]byte, error)
	// AgreeContext is Agree with a prompt that is withdrawn when ctx ends
	// (a timeout, or the asker went away). A withdrawn prompt returns
	// ErrCancelled; nothing is agreed.
	AgreeContext(ctx context.Context, k *Key, peer []byte, reason string) ([]byte, error)
	// Verify shows a biometric-only prompt with reason, not tied to any
	// key (no passcode fallback). Used to approve actions that belong to
	// no vault, such as pairing an MCP client. Withdrawn when ctx ends.
	Verify(ctx context.Context, reason string) error
}

// ErrDenied means the user cancelled or the biometric check failed.
var ErrDenied = errors.New("Touch ID was not approved")

// ErrCancelled means the prompt was withdrawn before the user answered:
// it timed out, or whoever asked went away.
var ErrCancelled = errors.New("the Touch ID request was withdrawn before it was answered")

// ErrInvalidated means the key can never be used again because the enrolled
// biometrics changed after it was made.
var ErrInvalidated = errors.New("this vault's key is permanently invalidated because Touch ID fingerprints changed; run cv recover with your recovery phrase")

// ErrUnsupported means this OS has no implementation yet.
var ErrUnsupported = errors.New("credential-vault doesn't support this operating system yet")
