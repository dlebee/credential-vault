package vaults

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/passkey"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// MethodPasskey is the kind of the iPhone passkey method: a passkey with the
// WebAuthn PRF extension, approved with Face ID on the phone (the system's QR
// and Bluetooth flow) or on a Mac that has the passkey. iCloud Keychain syncs
// the passkey: whoever controls the Apple Account can approve this unlock.
// Say so wherever the method is offered.
const MethodPasskey = "passkey"

const (
	passkeyMagic = "CVPK1"
	passkeySalt  = 32
	passkeyInfo  = "credential-vault/v1/unlock/passkey/key"
	passkeyAAD   = "credential-vault/v1/unlock/passkey/"
	passkeyRef   = "passkey:v1:"
)

// passkeyMethod is the passkey adapter for the common [Method] interface.
// Like every method it is global: the secret it seals is the master key or a
// share of it, never anything of one vault, and its registration is a
// [MethodRecord] in identity.json. Registration, adding it to the rule and
// the screens are the shared paths ([Manager.EnrollMethod]).
//
// Every Wrap picks a fresh random salt and stores it in the sealed blob, so
// the record needs no salt. Wrap and Unwrap each show one system sheet:
// there is no public key to seal with.
type passkeyMethod struct {
	p  passkey.Passkey
	rp string
}

func (passkeyMethod) Kind() string { return MethodPasskey }
func (passkeyMethod) Prompt() PromptOptions {
	return PromptOptions{PasswordFallback: true, Name: "iPhone passkey"}
}

// parsePasskey reads the credential out of a record: "passkey:v1:<rp>:<id>".
func parsePasskey(rec MethodRecord) (passkey.Credential, error) {
	rest, ok := strings.CutPrefix(rec.Key.ID, passkeyRef)
	if !ok {
		return passkey.Credential{}, fmt.Errorf("vaults: %q is not a passkey record", rec.ID)
	}
	rp, enc, ok := strings.Cut(rest, ":")
	id, err := base64.RawURLEncoding.DecodeString(enc)
	if !ok || rp == "" || err != nil || len(id) == 0 {
		return passkey.Credential{}, fmt.Errorf("vaults: %q has a bad passkey credential", rec.ID)
	}
	return passkey.Credential{ID: id, RP: rp}, nil
}

// Usable is true when the record is well formed and this build can use
// passkeys at all. Whether the passkey still exists cannot be known without
// a sheet, so a deleted passkey is not seen here.
func (m passkeyMethod) Usable(ctx context.Context, rec MethodRecord) bool {
	_, err := parsePasskey(rec)
	return err == nil && m.p != nil && m.p.Available(ctx) == nil
}

// Forget has nothing to remove: the passkey lives in the user's passwords
// and this app cannot delete it. It stays there, harmlessly.
func (passkeyMethod) Forget(context.Context, MethodRecord) error { return nil }

// Available says whether a passkey can be registered here now.
func (m passkeyMethod) Available(ctx context.Context) error {
	if m.p == nil {
		return notAddable("", true, passkey.ErrUnavailable)
	}
	if m.rp == "" {
		return notAddable("", true, errors.New("vaults: passkey: no relying party domain is configured in this build"))
	}
	if err := m.p.Available(ctx); err != nil {
		// Passkeys need a signed build with the domain's entitlement; a
		// build without it can never offer them.
		return notAddable("", errors.Is(err, passkey.ErrUnavailable), err)
	}
	return nil
}

func (passkeyMethod) aead(prf, salt []byte) (cipher.AEAD, error) {
	key, err := hkdf.Key(sha256.New, prf, salt, passkeyInfo, keyLen)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// mapErr turns port errors into the errors openRule already skips: a
// cancelled sheet moves on to the next method, a build without passkeys
// counts as a method that is gone. Anything else stops the rule.
func (passkeyMethod) mapErr(err error) error {
	switch {
	case errors.Is(err, passkey.ErrNotApproved):
		return fmt.Errorf("%w: %w", sealer.ErrNotApproved, err)
	case errors.Is(err, passkey.ErrUnavailable), errors.Is(err, passkey.ErrNoPRF):
		return fmt.Errorf("%w: %w", sealer.ErrUnknownKey, err)
	}
	return err
}

func (m passkeyMethod) Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	cred, err := parsePasskey(rec)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, passkeySalt)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	out, err := m.p.Assert(ctx, cred, [][]byte{salt}, "Add this passkey to unlock Credential Vault")
	if err != nil {
		return nil, m.mapErr(err)
	}
	defer wipeAll(out)
	if len(out) != 1 || !passkeyUsable(out[0]) {
		return nil, errors.New("vaults: passkey returned no usable output")
	}
	g, err := m.aead(out[0], salt)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := append([]byte(passkeyMagic), salt...)
	blob = append(blob, nonce...)
	return g.Seal(blob, nonce, share, []byte(passkeyAAD+rec.ID)), nil
}

func (m passkeyMethod) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	cred, err := parsePasskey(rec)
	if err != nil {
		return nil, err
	}
	head := len(passkeyMagic) + passkeySalt
	if len(sealed) < head+12 || !bytes.HasPrefix(sealed, []byte(passkeyMagic)) {
		return nil, errors.New("vaults: passkey blob is not valid")
	}
	salt := sealed[len(passkeyMagic):head]
	out, err := m.p.Assert(ctx, cred, [][]byte{salt}, reason)
	if err != nil {
		return nil, m.mapErr(err)
	}
	defer wipeAll(out)
	if len(out) != 1 || !passkeyUsable(out[0]) {
		return nil, errors.New("vaults: passkey returned no usable output")
	}
	g, err := m.aead(out[0], salt)
	if err != nil {
		return nil, err
	}
	n := g.NonceSize()
	if len(sealed) < head+n {
		return nil, errors.New("vaults: passkey blob is not valid")
	}
	plain, err := g.Open(nil, sealed[head:head+n], sealed[head+n:], []byte(passkeyAAD+rec.ID))
	if err != nil {
		// The passkey answered but its secret is not the one that sealed
		// this share: another sharing path gave different PRF bytes, or
		// this is another passkey. The method no longer opens the master key.
		return nil, fmt.Errorf("%w: %w", sealer.ErrKeyInvalidated, ErrMethodSecretChanged)
	}
	return plain, nil
}

// Enroll registers a passkey for the build's relying party and returns the
// installation's record. One sheet creates the credential. A second sheet
// asks for two salts at once and refuses the passkey unless both come back,
// differ and are the right length, so a passkey whose provider gives no PRF
// is never registered. It cannot show that another sharing path would give
// the same bytes: only a test on the real devices can.
func (m passkeyMethod) Enroll(ctx context.Context, id, label string) (MethodRecord, error) {
	if err := m.Available(ctx); err != nil {
		return MethodRecord{}, err
	}
	if strings.ContainsAny(m.rp, ":\x00") {
		return MethodRecord{}, errors.New("vaults: passkey: bad relying party domain")
	}
	cred, err := m.p.Register(ctx, m.rp, label)
	if err != nil {
		return MethodRecord{}, m.mapEnrollErr(err)
	}
	a, b := make([]byte, passkeySalt), make([]byte, passkeySalt)
	if _, err := rand.Read(a); err != nil {
		return MethodRecord{}, err
	}
	if _, err := rand.Read(b); err != nil {
		return MethodRecord{}, err
	}
	// The credential now exists in the user's passkeys and cannot be removed
	// from here. Every failure from now on says so.
	stray := func(err error) error {
		return fmt.Errorf("%w (a passkey named %q was created for %s and is not in use: delete it in Passwords)", err, label, m.rp)
	}
	out, err := m.p.Assert(ctx, cred, [][]byte{a, b}, "Check that this passkey can unlock Credential Vault")
	if err != nil {
		return MethodRecord{}, stray(m.mapEnrollErr(err))
	}
	defer wipeAll(out)
	if len(out) != 2 || !passkeyUsable(out[0]) || !passkeyUsable(out[1]) || bytes.Equal(out[0], out[1]) {
		return MethodRecord{}, stray(passkey.ErrNoPRF)
	}
	return MethodRecord{ID: id, Kind: MethodPasskey, Key: keyRefDisk{
		ID:    passkeyRef + cred.RP + ":" + base64.RawURLEncoding.EncodeToString(cred.ID),
		Label: label,
	}}, nil
}

// mapEnrollErr keeps a cancelled sheet recognisable as "not approved".
func (passkeyMethod) mapEnrollErr(err error) error {
	if errors.Is(err, passkey.ErrNotApproved) {
		return fmt.Errorf("%w: %w", sealer.ErrNotApproved, err)
	}
	return err
}

// passkeyUsable is a PRF output of the right length that is not all zero
// bytes, as a provider with no real secret behind it would return.
func passkeyUsable(b []byte) bool {
	if len(b) != passkey.OutputLen {
		return false
	}
	return !bytes.Equal(b, make([]byte, passkey.OutputLen))
}

func wipeAll(bs [][]byte) {
	for _, b := range bs {
		wipe(b)
	}
}
