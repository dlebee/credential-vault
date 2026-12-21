// Package sealer is the macOS Secure Enclave sealer for
// core/ports/sealer. Keys are CryptoKit Secure Enclave P-256
// key-agreement keys. The dataRepresentation blob is stored in a 0600
// file under the app root, named by KeyRef.ID.
//
// Build the Swift library first:
//
//	make -C apps/macos/native sealer
package sealer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sync"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

// nativeOps is the Secure Enclave and keychain surface. Tests fake it.
type nativeOps interface {
	create(id, label string, policy Policy) error
	wrap(id, label string, plaintext []byte) ([]byte, int32, string)
	unwrap(ctx context.Context, id, label string, wrapped []byte, reason string) ([]byte, int32, string)
	delete(id, label string) (int32, string)
}

// Sealer holds Secure Enclave keys. Construct with New.
type Sealer struct {
	approver biometric.Approver
	native   nativeOps
	// caps reads what this Mac can do, without a prompt (ReadCapabilities).
	caps func() Capabilities
	mu   sync.Mutex
}

// New returns a sealer. approver is the Touch ID port from biometric.New.
// Unwrap prompts through the key's access control, with reason as the
// dialog text, so the person sees one Touch ID sheet. The approver is
// kept for the same constructor shape as the software fake; the hardware
// key is what refuses a cached "yes".
func New(approver biometric.Approver) port.Sealer {
	return &Sealer{approver: approver, native: realNative{}, caps: ReadCapabilities}
}

var (
	_ port.Sealer       = (*Sealer)(nil)
	_ port.PasswordKeys = (*Sealer)(nil)
)

func newWith(approver biometric.Approver, native nativeOps) *Sealer {
	return &Sealer{approver: approver, native: native, caps: ReadCapabilities}
}

// PasswordAvailable implements core/ports/sealer.PasswordKeys from the
// prompt-free detection (Detect): a Secure Enclave and a Mac whose owner
// authentication can be evaluated. A Mac with no login password is
// port.ErrNoPassword.
func (s *Sealer) PasswordAvailable(ctx context.Context) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	read := s.caps
	if read == nil {
		read = ReadCapabilities
	}
	c := read()
	if c.SecureEnclave && c.OwnerAuthCode == laPasscodeNotSet {
		return port.ErrNoPassword
	}
	if o := Detect(c).MacPassword; !o.Available {
		return fmt.Errorf("sealer: %s", o.Reason)
	}
	return nil
}

// CreatePasswordKey implements core/ports/sealer.PasswordKeys: a key whose
// every use is approved with the login password (PolicyPassword). It does
// not prompt. It is refused first when PasswordAvailable is, so no key is
// made that could never be approved.
func (s *Sealer) CreatePasswordKey(ctx context.Context, label string) (port.KeyRef, error) {
	if err := s.PasswordAvailable(ctx); err != nil {
		return port.KeyRef{}, err
	}
	return s.CreateKeyWithPolicy(ctx, label, PolicyPassword)
}

func (s *Sealer) ready(ctx context.Context) error {
	if s == nil {
		return errors.New("sealer: nil sealer")
	}
	if ctx == nil {
		return errors.New("sealer: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	if s.native == nil {
		return errors.New("sealer: no native backend")
	}
	return nil
}

// CreateKey implements core/ports/sealer.Sealer. It does not prompt. The key
// is a Touch ID key; use CreateKeyWithPolicy for the Mac password.
func (s *Sealer) CreateKey(ctx context.Context, label string) (port.KeyRef, error) {
	return s.CreateKeyWithPolicy(ctx, label, PolicyTouchID)
}

// CreateKeyWithPolicy is CreateKey with a choice of what the Secure Enclave
// demands on use. It does not prompt, and the key never leaves the enclave.
func (s *Sealer) CreateKeyWithPolicy(ctx context.Context, label string, policy Policy) (port.KeyRef, error) {
	if err := s.ready(ctx); err != nil {
		return port.KeyRef{}, err
	}
	if !policy.valid() {
		return port.KeyRef{}, fmt.Errorf("sealer: unknown key policy %q", string(policy))
	}
	if policy == "" {
		policy = PolicyTouchID
	}
	if err := checkLabel(label); err != nil {
		return port.KeyRef{}, err
	}
	id, err := newID()
	if err != nil {
		return port.KeyRef{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return port.KeyRef{}, fmt.Errorf("sealer: %w", err)
	}
	if err := s.native.create(id, label, policy); err != nil {
		return port.KeyRef{}, err
	}
	return port.KeyRef{ID: id, Label: label}, nil
}

// Wrap implements core/ports/sealer.Sealer. Public-key ECDH + HKDF +
// AES-GCM, no prompt.
func (s *Sealer) Wrap(ctx context.Context, key port.KeyRef, plaintext []byte) ([]byte, error) {
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	if err := checkRef(key); err != nil {
		return nil, err
	}
	plain := append([]byte(nil), plaintext...)
	defer wipe(plain)

	s.mu.Lock()
	defer s.mu.Unlock()
	blob, code, detail := s.native.wrap(key.ID, key.Label, plain)
	if err := mapNativeErr(ctx, "wrap", code, detail); err != nil {
		wipe(blob)
		return nil, err
	}
	return blob, nil
}

// Unwrap implements core/ports/sealer.Sealer. Loading the enclave key
// shows Touch ID; the reason is the LAContext localizedReason.
func (s *Sealer) Unwrap(ctx context.Context, key port.KeyRef, wrapped []byte, reason string) ([]byte, error) {
	waiting.Notify()
	if err := s.ready(ctx); err != nil {
		return nil, err
	}
	if err := checkRef(key); err != nil {
		return nil, err
	}
	if err := (biometric.Request{Vault: key.Label, Reason: reason}).Validate(); err != nil {
		return nil, fmt.Errorf("sealer: unwrap: %w", err)
	}
	blob := append([]byte(nil), wrapped...)
	defer wipe(blob)

	s.mu.Lock()
	defer s.mu.Unlock()
	plain, code, detail := s.native.unwrap(ctx, key.ID, key.Label, blob, reason)
	if err := mapNativeErr(ctx, "unwrap", code, detail); err != nil {
		wipe(plain)
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		wipe(plain)
		return nil, fmt.Errorf("sealer: unwrap: %w", err)
	}
	return plain, nil
}

// Delete implements core/ports/sealer.Sealer. An invalidated key can still
// be removed.
func (s *Sealer) Delete(ctx context.Context, key port.KeyRef) error {
	if err := s.ready(ctx); err != nil {
		return err
	}
	if err := checkRef(key); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	code, detail := s.native.delete(key.ID, key.Label)
	return mapNativeErr(ctx, "delete", code, detail)
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("sealer: key id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func wipe(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
