//go:build fakes

// Package sealer is a software Secure Enclave for tests (build tag fakes).
// Keys are P-256. The API returns a KeyRef and wrapped blobs only; private
// key bytes stay inside Enclave.
package sealer

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/sealer"
)

// Enclave is an in-memory sealer. It must be constructed with New and must
// not be copied.
type Enclave struct {
	mu       sync.Mutex
	approver port.Approver
	gen      uint64
	keys     map[string]*record
	noBio    bool
	noPass   bool
}

type record struct {
	label string
	gen   uint64
	priv  *ecdh.PrivateKey
	// password marks a key approved with the login password: Touch ID
	// being unavailable or the fingerprints changing do not affect it.
	password bool
}

// New returns a software enclave that asks approver before every successful
// cryptographic unwrap. A nil approver makes Unwrap return an error.
func New(approver port.Approver) *Enclave {
	return &Enclave{
		approver: approver,
		keys:     make(map[string]*record),
	}
}

var (
	_ port.Sealer       = (*Enclave)(nil)
	_ port.PasswordKeys = (*Enclave)(nil)
	_ port.KeyProver    = (*Enclave)(nil)
)

// CreateKey implements port.Sealer. label is stored on the reference and
// sent as Request.Vault when the key is unwrapped.
func (e *Enclave) CreateKey(ctx context.Context, label string) (port.KeyRef, error) {
	return e.create(ctx, label, false)
}

// CreatePasswordKey implements port.PasswordKeys: a key approved through
// the same approver, unaffected by SimulateNoBiometry and
// SimulateEnrollmentChange.
func (e *Enclave) CreatePasswordKey(ctx context.Context, label string) (port.KeyRef, error) {
	return e.create(ctx, label, true)
}

// PasswordAvailable implements port.PasswordKeys.
func (e *Enclave) PasswordAvailable(ctx context.Context) error {
	if err := e.ready(ctx); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.noPass {
		return port.ErrNoPassword
	}
	return nil
}

func (e *Enclave) create(ctx context.Context, label string, password bool) (port.KeyRef, error) {
	if err := e.ready(ctx); err != nil {
		return port.KeyRef{}, err
	}
	if label == "" {
		return port.KeyRef{}, errors.New("sealer: empty key label")
	}
	e.mu.Lock()
	noBio, noPass := e.noBio, e.noPass
	e.mu.Unlock()
	if password && noPass {
		return port.KeyRef{}, port.ErrNoPassword
	}
	if !password && noBio {
		return port.KeyRef{}, port.ErrNoBiometry
	}
	priv, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return port.KeyRef{}, fmt.Errorf("sealer: generate key: %w", err)
	}
	id, err := newID()
	if err != nil {
		return port.KeyRef{}, err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return port.KeyRef{}, fmt.Errorf("sealer: %w", err)
	}
	if e.keys == nil {
		e.keys = make(map[string]*record)
	}
	for {
		if _, exists := e.keys[id]; !exists {
			break
		}
		id, err = newID()
		if err != nil {
			return port.KeyRef{}, err
		}
	}
	e.keys[id] = &record{label: label, gen: e.gen, priv: priv, password: password}
	return port.KeyRef{ID: id, Label: label, PublicKey: encodePub(priv)}, nil
}

func encodePub(priv *ecdh.PrivateKey) string {
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// StoredPublicKey implements port.KeyProver.
func (e *Enclave) StoredPublicKey(ctx context.Context, key port.KeyRef) (string, error) {
	if err := e.ready(ctx); err != nil {
		return "", err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.usable(key)
	if err != nil {
		return "", err
	}
	return encodePub(rec.priv), nil
}

// UnwrapKey implements port.KeyProver.
func (e *Enclave) UnwrapKey(ctx context.Context, key port.KeyRef, wrapped []byte, reason string) ([]byte, string, error) {
	return e.unwrap(ctx, key, wrapped, reason)
}

// Wrap implements port.Sealer. It seals with the public key and does not
// call the approver.
func (e *Enclave) Wrap(ctx context.Context, key port.KeyRef, plaintext []byte) ([]byte, error) {
	if err := e.ready(ctx); err != nil {
		return nil, err
	}
	plaintext = bytes.Clone(plaintext)
	e.mu.Lock()
	rec, err := e.usable(key)
	if err != nil {
		e.mu.Unlock()
		return nil, err
	}
	if key.PublicKey == "" {
		e.mu.Unlock()
		return nil, port.ErrNoPublicKey
	}
	if key.PublicKey != encodePub(rec.priv) {
		e.mu.Unlock()
		return nil, port.ErrKeyMismatch
	}
	pubBytes := bytes.Clone(rec.priv.PublicKey().Bytes())
	gen := rec.gen
	e.mu.Unlock()

	pub, err := ecdh.P256().NewPublicKey(pubBytes)
	if err != nil {
		return nil, fmt.Errorf("sealer: public key: %w", err)
	}
	blob, err := seal(pub, plaintext, aadFor(key.ID, key.Label))
	if err != nil {
		return nil, fmt.Errorf("sealer: wrap: %w", err)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err = e.usable(key)
	if err != nil {
		return nil, err
	}
	if rec.gen != gen {
		return nil, port.ErrKeyInvalidated
	}
	return blob, nil
}

// Unwrap implements port.Sealer. A structurally valid blob is opened only
// after a fresh Approved result. Malformed blobs are refused before the prompt.
func (e *Enclave) Unwrap(ctx context.Context, key port.KeyRef, wrapped []byte, reason string) ([]byte, error) {
	plain, _, err := e.unwrap(ctx, key, wrapped, reason)
	return plain, err
}

func (e *Enclave) unwrap(ctx context.Context, key port.KeyRef, wrapped []byte, reason string) ([]byte, string, error) {
	fail := func(err error) ([]byte, string, error) { return nil, "", err }
	if err := e.ready(ctx); err != nil {
		return fail(err)
	}
	if e.approver == nil {
		return fail(errors.New("sealer: no biometric approver"))
	}
	wrapped = bytes.Clone(wrapped)

	e.mu.Lock()
	rec, err := e.usable(key)
	if err != nil {
		e.mu.Unlock()
		return fail(err)
	}
	label := rec.label
	noBio, noPass := e.noBio, e.noPass
	e.mu.Unlock()
	if rec.password && noPass {
		return fail(port.ErrNoPassword)
	}
	if !rec.password && noBio {
		return fail(port.ErrNoBiometry)
	}

	eph, nonce, ct, err := parse(wrapped)
	if err != nil {
		return fail(fmt.Errorf("sealer: unwrap: %w", err))
	}

	res, err := e.approver.Approve(ctx, port.Request{Vault: label, Reason: reason})
	if err != nil {
		return fail(fmt.Errorf("sealer: biometric approval: %w", err))
	}
	if res.Decision != port.Approved {
		return fail(notApproved(res.Decision))
	}
	if err := ctx.Err(); err != nil {
		return fail(fmt.Errorf("sealer: %w", err))
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err = e.usable(key)
	if err != nil {
		return fail(err)
	}
	plain, err := open(rec.priv, eph, nonce, ct, aadFor(key.ID, label))
	if err != nil {
		return fail(fmt.Errorf("sealer: unwrap: %w", err))
	}
	return plain, encodePub(rec.priv), nil
}

// Delete implements port.Sealer. An invalidated key can still be deleted.
func (e *Enclave) Delete(ctx context.Context, key port.KeyRef) error {
	if err := e.ready(ctx); err != nil {
		return err
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	rec, err := e.get(key)
	if err != nil {
		return err
	}
	rec.priv = nil
	delete(e.keys, key.ID)
	return nil
}

// Keys returns how many keys the enclave currently holds, including
// invalidated keys that have not been deleted.
func (e *Enclave) Keys() int {
	if e == nil {
		return 0
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.keys)
}

// SimulateEnrollmentChange invalidates every existing Touch ID key, as a
// change to the enrolled biometrics does; password keys keep working. Keys created after the call are usable.
// Wrap and Unwrap of an invalidated key return ErrKeyInvalidated until Delete.
func (e *Enclave) SimulateEnrollmentChange() {
	e.simulateEnrollmentChange()
}

// SimulateNoBiometry makes the enclave behave like a Mac with no usable
// Touch ID (no sensor, or no fingerprint enrolled): CreateKey and Unwrap
// return ErrNoBiometry without prompting. Wrap and Delete, which need no
// Touch ID, still work. Off again with false.
func (e *Enclave) SimulateNoBiometry(on bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.noBio = on
	e.mu.Unlock()
}

// SimulateNoPassword makes the enclave behave like a Mac with no login
// password: PasswordAvailable and CreatePasswordKey return ErrNoPassword,
// and so does Unwrap of a password key. Off again with false.
func (e *Enclave) SimulateNoPassword(on bool) {
	if e == nil {
		return
	}
	e.mu.Lock()
	e.noPass = on
	e.mu.Unlock()
}

// simulateEnrollmentChange invalidates the Touch ID keys. Password keys
// are not bound to the fingerprints: they keep working, and keys made
// later belong to the new generation.
func (e *Enclave) simulateEnrollmentChange() {
	if e == nil {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.gen++
	for _, rec := range e.keys {
		if rec.password {
			rec.gen = e.gen
			continue
		}
		rec.priv = nil
	}
}

func (e *Enclave) ready(ctx context.Context) error {
	if e == nil {
		return errors.New("sealer: nil sealer")
	}
	if ctx == nil {
		return errors.New("sealer: nil context")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("sealer: %w", err)
	}
	return nil
}

func (e *Enclave) get(key port.KeyRef) (*record, error) {
	if key.ID == "" {
		return nil, port.ErrUnknownKey
	}
	rec := e.keys[key.ID]
	if rec == nil || rec.label != key.Label {
		return nil, port.ErrUnknownKey
	}
	return rec, nil
}

func (e *Enclave) usable(key port.KeyRef) (*record, error) {
	rec, err := e.get(key)
	if err != nil {
		return nil, err
	}
	if rec.priv == nil || rec.gen != e.gen {
		return nil, port.ErrKeyInvalidated
	}
	return rec, nil
}

func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("sealer: key id: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

func notApproved(d port.Decision) error {
	if d == "" {
		d = "unspecified"
	}
	return fmt.Errorf("%w (%s)", port.ErrNotApproved, d)
}
