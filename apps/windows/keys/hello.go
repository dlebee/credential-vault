package keys

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/waiting"
)

// HelloRP names the app to Windows Hello. It is a name, never contacted.
const HelloRP = "credential-vault.local"

const helloInfo = "credential-vault/windows/v1/hello"

// HelloKeys is the "touchid" unlock method on Windows: core/ports/sealer and
// core/ports/biometric over Windows Hello. What it seals is sealed to a public
// key; the private half is worked out from Hello's secret and the service's
// half each time, and is never stored.
type HelloKeys struct {
	desk Desk
	st   store
	mu   sync.Mutex
}

var (
	_ sealer.Sealer      = (*HelloKeys)(nil)
	_ sealer.KeyProver   = (*HelloKeys)(nil)
	_ biometric.Approver = (*HelloKeys)(nil)
	_ biometric.Checker  = (*HelloKeys)(nil)
)

// NewHello returns Windows Hello. dir is private to the service.
func NewHello(desk Desk, dir string) *HelloKeys {
	return &HelloKeys{desk: desk, st: store{dir}}
}

// Availability implements biometric.Checker.
func (h *HelloKeys) Availability(ctx context.Context) biometric.Availability {
	switch err := h.desk.Ready(ctx, Hello, "", nil); {
	case err == nil:
		return biometric.Available
	case errors.Is(err, ErrNone):
		return biometric.NotAvailable
	}
	return biometric.Unknown
}

func sealErr(err error) error {
	switch {
	case errors.Is(err, ErrNone):
		return sealer.ErrNoBiometry
	case errors.Is(err, ErrOther):
		return sealer.ErrKeyInvalidated
	case errors.Is(err, ErrCancelled), errors.Is(err, ErrTimeout),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", sealer.ErrNotApproved, err)
	}
	return fmt.Errorf("%w: Windows Hello: %w", sealer.ErrEnclave, err)
}

func helloSalt() []byte { s := sha256.Sum256([]byte(helloInfo)); return s[:] }

// CreateKey implements sealer.Sealer. Unlike a Mac, Windows asks here: to make
// the credential, and on older Windows once more for its secret. The secret
// that comes with a new credential is not signed. The caller proves the key by
// opening something with it, as a Mac's key is proven, before it is relied on.
func (h *HelloKeys) CreateKey(ctx context.Context, label string) (sealer.KeyRef, error) {
	waiting.Notify()
	h.mu.Lock()
	defer h.mu.Unlock()
	r := MakeRequest{Kind: Hello, RP: HelloRP, User: "Credential Vault", ClientData: clientData("webauthn.create", HelloRP), Salt: helloSalt()}
	out, err := h.desk.Make(ctx, r)
	if err != nil {
		return sealer.KeyRef{}, sealErr(err)
	}
	defer clear(out.Secret)
	id, pub, uv, err := made(out.AuthData, HelloRP)
	if err != nil {
		return sealer.KeyRef{}, err
	}
	if !uv {
		return sealer.KeyRef{}, errors.New("keys: Windows Hello checked nobody")
	}
	rec, err := h.st.add(record{Kind: Hello, RP: HelloRP, ID: id, Pub: pub, UV: true})
	if err != nil {
		return sealer.KeyRef{}, err
	}
	var priv hpke.PrivateKey
	if len(out.Secret) == 32 {
		priv, err = private(rec, out.Secret)
	} else {
		priv, err = h.private(ctx, rec, "")
	}
	if err != nil {
		_ = os.Remove(h.st.path(id))
		return sealer.KeyRef{}, err
	}
	rec.Seal = priv.PublicKey().Bytes()
	if err := h.st.save(rec); err != nil {
		return sealer.KeyRef{}, err
	}
	// The public key in the reference is the one just worked out, not the
	// stored record read back.
	return sealer.KeyRef{ID: "hello:v1:" + base64.RawURLEncoding.EncodeToString(id), Label: label, PublicKey: encodeSeal(rec.Seal)}, nil
}

func encodeSeal(pub []byte) string { return base64.StdEncoding.EncodeToString(pub) }

func (h *HelloKeys) find(key sealer.KeyRef) (record, error) {
	b64, ok := strings.CutPrefix(key.ID, "hello:v1:")
	id, err := base64.RawURLEncoding.DecodeString(b64)
	if !ok || err != nil || len(id) == 0 {
		return record{}, sealer.ErrUnknownKey
	}
	rec, err := h.st.load(id)
	if errors.Is(err, os.ErrNotExist) || err == nil && (rec.Kind != Hello || len(rec.Seal) == 0) {
		return record{}, sealer.ErrUnknownKey
	}
	return rec, err
}

// ask gets one signed, checked answer from the credential.
func (h *HelloKeys) ask(ctx context.Context, rec record, salt []byte, reason string) ([]byte, error) {
	r := GetRequest{Kind: Hello, RP: rec.RP, ID: rec.ID, UV: true, Salt: salt, Reason: reason, ClientData: clientData("webauthn.get", rec.RP)}
	out, err := h.desk.Get(ctx, r)
	if err != nil {
		return nil, err
	}
	if err := checkSigned(r, out, rec.Pub); err != nil {
		clear(out.Secret)
		return nil, err
	}
	return out.Secret, nil
}

func (h *HelloKeys) private(ctx context.Context, rec record, reason string) (hpke.PrivateKey, error) {
	secret, err := h.ask(ctx, rec, helloSalt(), reason)
	if err != nil {
		return nil, sealErr(err)
	}
	defer clear(secret)
	return private(rec, secret)
}

func private(rec record, secret []byte) (hpke.PrivateKey, error) {
	seed, err := rec.mix(secret, "hello")
	if err != nil {
		return nil, sealErr(err)
	}
	defer clear(seed)
	return hpke.DHKEM(ecdh.X25519()).DeriveKeyPair(seed)
}

// Wrap implements sealer.Sealer. No prompt. It seals only to the public key
// the caller recorded for the key; the stored record must still name it. The
// records are in a folder only the service can write, so this is a second
// check, not the only one.
func (h *HelloKeys) Wrap(_ context.Context, key sealer.KeyRef, plaintext []byte) ([]byte, error) {
	rec, err := h.find(key)
	if err != nil {
		return nil, err
	}
	if key.PublicKey == "" {
		return nil, sealer.ErrNoPublicKey
	}
	if key.PublicKey != encodeSeal(rec.Seal) {
		return nil, sealer.ErrKeyMismatch
	}
	pub, err := hpke.DHKEM(ecdh.X25519()).NewPublicKey(rec.Seal)
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(helloInfo+"\x00"+key.Label), plaintext)
}

// Unwrap implements sealer.Sealer.
func (h *HelloKeys) Unwrap(ctx context.Context, key sealer.KeyRef, wrapped []byte, reason string) ([]byte, error) {
	out, _, err := h.UnwrapKey(ctx, key, wrapped, reason)
	return out, err
}

// UnwrapKey implements sealer.KeyProver: the public key returned belongs to
// the private key that just opened the blob.
func (h *HelloKeys) UnwrapKey(ctx context.Context, key sealer.KeyRef, wrapped []byte, reason string) ([]byte, string, error) {
	waiting.Notify()
	rec, err := h.find(key)
	if err != nil {
		return nil, "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	priv, err := h.private(ctx, rec, reason)
	if err != nil {
		return nil, "", err
	}
	out, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(helloInfo+"\x00"+key.Label), wrapped)
	if err != nil {
		return nil, "", fmt.Errorf("%w: what was sealed does not open", sealer.ErrEnclave)
	}
	return out, encodeSeal(priv.PublicKey().Bytes()), nil
}

// StoredPublicKey implements sealer.KeyProver from the stored record.
func (h *HelloKeys) StoredPublicKey(_ context.Context, key sealer.KeyRef) (string, error) {
	rec, err := h.find(key)
	if err != nil {
		return "", err
	}
	return encodeSeal(rec.Seal), nil
}

// Delete implements sealer.Sealer. Windows keeps the credential in its own
// list (Settings, Accounts, Passkeys); without the service's half it is of no
// use.
func (h *HelloKeys) Delete(_ context.Context, key sealer.KeyRef) error {
	rec, err := h.find(key)
	if err != nil {
		return err
	}
	return os.Remove(h.st.path(rec.ID))
}

// Approve implements biometric.Approver with any Hello key of this
// installation. Without one there is nothing whose answer could be checked.
func (h *HelloKeys) Approve(ctx context.Context, req biometric.Request) (biometric.Result, error) {
	if err := req.Validate(); err != nil {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	recs, err := h.st.all(Hello)
	if err != nil {
		return "", err
	}
	if len(recs) == 0 {
		return biometric.Unavailable, nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err = h.ask(ctx, recs[0], nil, req.Reason)
	switch {
	case err == nil:
		return biometric.Approved, nil
	case ctx.Err() != nil:
		return "", ctx.Err()
	case errors.Is(err, ErrCancelled):
		return biometric.Cancelled, nil
	case errors.Is(err, ErrTimeout):
		return biometric.TimedOut, nil
	case errors.Is(err, ErrNone), errors.Is(err, ErrOther):
		return biometric.Unavailable, nil
	}
	return "", err
}
