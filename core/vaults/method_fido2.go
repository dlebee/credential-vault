package vaults

import (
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

	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// MethodFIDO2 is the kind of a security key (YubiKey and other FIDO2 keys)
// used through the hmac-secret extension.
const MethodFIDO2 = "fido2"

// fido2RP is the relying party id of every credential this app registers.
// It is a name, never contacted.
const fido2RP = "credential-vault.local"

const (
	fido2Magic   = "CVF1"
	fido2KDFInfo = "credential-vault/v1/fido2/share"
)

// securityKey is the Method for a FIDO2 key. A key is registered once for
// the installation (see [EnrollSecurityKey]); the record goes into
// identity.json and the key is not tied to any vault. Whatever the app seals
// with it gets its own random salt, stored in front of the sealed bytes. The
// key turns that salt into a secret only while the user touches it.
type securityKey struct {
	tok fido2.Token
	ask fido2.PINFunc
}

func (securityKey) Kind() string { return MethodFIDO2 }
func (securityKey) Prompt() PromptOptions {
	return PromptOptions{PasswordFallback: false, Name: "security key"}
}

// parseSecurityKey reads the credential out of a record.
func parseSecurityKey(rec MethodRecord) (fido2.Credential, error) {
	p := strings.Split(rec.Key.ID, ":")
	if len(p) != 4 || p[0] != "fido2" || p[1] != "v1" || (p[2] != "0" && p[2] != "1") {
		return fido2.Credential{}, fmt.Errorf("vaults: %q is not a security key record", rec.ID)
	}
	id, err := base64.RawURLEncoding.DecodeString(p[3])
	if err != nil || len(id) == 0 {
		return fido2.Credential{}, fmt.Errorf("vaults: %q has a bad credential id", rec.ID)
	}
	return fido2.Credential{ID: id, UV: p[2] == "1"}, nil
}

// EnrollSecurityKey registers a plugged-in key: one touch (and the key's PIN
// when it has one). The returned record goes into identity.json. The
// credential id it holds is public; nothing secret is stored.
func EnrollSecurityKey(ctx context.Context, tok fido2.Token, ask fido2.PINFunc, id, label string) (MethodRecord, error) {
	if id == "" || strings.Contains(id, "\x00") {
		return MethodRecord{}, errors.New("vaults: a security key needs a method id")
	}
	var c fido2.Credential
	var err error
	ctx = newKeyCtx(ctx, label)
	if ex, ok := tok.(fido2.Excluder); ok && len(registeredKeys(ctx)) > 0 {
		// A key already added is not registered a second time.
		c, err = ex.EnrollExcluding(ctx, fido2RP, ask, registeredKeys(ctx))
	} else {
		c, err = tok.Enroll(ctx, fido2RP, ask)
	}
	if err != nil {
		return MethodRecord{}, mapSecurityKeyErr(err)
	}
	uv := "0"
	if c.UV {
		uv = "1"
	}
	return MethodRecord{ID: id, Kind: MethodFIDO2, Key: keyRefDisk{
		ID:    "fido2:v1:" + uv + ":" + base64.RawURLEncoding.EncodeToString(c.ID),
		Label: label,
	}}, nil
}

// mapSecurityKeyErr translates the port's errors to the ones the rule code
// understands: a gone key or a wrong key moves on to the next option; a
// missing touch is "not approved"; a blocked PIN is a dead key.
func mapSecurityKeyErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, fido2.ErrNoKey), errors.Is(err, fido2.ErrNoCredential):
		return fmt.Errorf("%w: %w", sealer.ErrUnknownKey, err)
	case errors.Is(err, fido2.ErrNotTouched), errors.Is(err, fido2.ErrPINInvalid), errors.Is(err, fido2.ErrPINNeeded), errors.Is(err, fido2.ErrPINAuthBlocked),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return fmt.Errorf("%w: %w", sealer.ErrNotApproved, err)
	case errors.Is(err, fido2.ErrPINBlocked):
		return fmt.Errorf("%w: %w", sealer.ErrKeyInvalidated, err)
	}
	return err
}

func shareKey(secret []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, secret, nil, fido2KDFInfo, keyLen)
	if err != nil {
		return nil, err
	}
	defer wipe(k)
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

// Wrap seals share (a share of a rule, or the master key itself). It needs
// the key: one touch.
//
// Layout: "CVF1" | salt (32) | nonce (12) | AES-GCM(share), with the record
// id as associated data so a blob cannot be moved to another method.
func (s securityKey) Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	c, err := parseSecurityKey(rec)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, fido2.SaltLen)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	secret, err := s.tok.Secret(newKeyCtx(ctx, rec.Key.Label), fido2RP, c, memoAsk(ctx, s.ask, StepSeal), salt)
	if err != nil {
		return nil, mapSecurityKeyErr(err)
	}
	defer wipe(secret)
	g, err := shareKey(secret)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, g.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	blob := append(append([]byte(fido2Magic), salt...), nonce...)
	return g.Seal(blob, nonce, share, []byte(rec.ID)), nil
}

// Unwrap opens a sealed share. It needs the key: one touch, and the PIN when
// the credential was enrolled with one.
func (s securityKey) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	c, err := parseSecurityKey(rec)
	if err != nil {
		return nil, err
	}
	const head = len(fido2Magic) + fido2.SaltLen + 12
	if len(sealed) <= head || string(sealed[:len(fido2Magic)]) != fido2Magic {
		return nil, fmt.Errorf("vaults: %q holds a bad sealed share", rec.ID)
	}
	salt := sealed[len(fido2Magic) : len(fido2Magic)+fido2.SaltLen]
	nonce := sealed[len(fido2Magic)+fido2.SaltLen : head]
	// Who is asking and why goes with it, for the PIN window to show.
	ctx = fido2.WithReason(ctx, reason)
	secret, err := s.tok.Secret(fido2.WithKeyRole(fido2.WithKeyName(ctx, rec.Key.Label), fido2.RoleCurrent), fido2RP, c, plainAsk(s.ask), salt)
	if err != nil {
		return nil, mapSecurityKeyErr(err)
	}
	defer wipe(secret)
	g, err := shareKey(secret)
	if err != nil {
		return nil, err
	}
	share, err := g.Open(nil, nonce, sealed[head:], []byte(rec.ID))
	if err != nil {
		// A key that holds the credential but gives another secret: the
		// salt or the blob was changed. Say so; never retry with others.
		return nil, fmt.Errorf("vaults: %q: %w", rec.ID, ErrSealed)
	}
	return share, nil
}

// Warm says whether the key of this record has a live token held, so asking it
// is a touch only. Several keys in one slot: the warm one is asked first.
func (s securityKey) Warm(ctx context.Context, rec MethodRecord) bool {
	w, ok := s.tok.(fido2.Warmer)
	if !ok {
		return false
	}
	c, err := parseSecurityKey(rec)
	if err != nil {
		return false
	}
	return w.Warm(ctx, fido2RP, c)
}

// Usable says whether the record is well formed. Whether the key is plugged
// in is not a property of the record, and asking the key needs a touch.
func (securityKey) Usable(_ context.Context, rec MethodRecord) bool {
	_, err := parseSecurityKey(rec)
	return err == nil
}

// Forget has nothing to remove: the credential is not stored on the key (it
// is non-resident) and nothing else lives outside identity.json. The
// credential stays registered on the physical key, harmlessly, until the
// key is reset.
func (securityKey) Forget(context.Context, MethodRecord) error { return nil }

// Available says whether this build talks to security keys. It does not ask
// for one to be plugged in: adding a key waits for it ([awaitKey]), so the
// method can be chosen first. It makes securityKey an [Enroller], so
// registration goes through the shared [Manager.EnrollMethod] flow like every
// other method.
func (s securityKey) Available(context.Context) error {
	if s.tok == nil {
		return notAddable("", true, errSecurityKeysUnavailable)
	}
	return nil
}

// Reachable says, without a touch, whether a key is plugged in to answer now.
func (s securityKey) Reachable(ctx context.Context) error {
	if s.tok == nil {
		return errSecurityKeysUnavailable
	}
	if !s.tok.Present(ctx) {
		return fido2.ErrNoKey
	}
	return nil
}

// Enroll registers the plugged-in key: one touch, and its PIN when it has
// one. Called by [Manager.EnrollMethod].
func (s securityKey) Enroll(ctx context.Context, id, label string) (MethodRecord, error) {
	if s.tok == nil {
		return MethodRecord{}, errSecurityKeysUnavailable
	}
	return EnrollSecurityKey(ctx, s.tok, memoAsk(ctx, s.ask, StepRegister), id, label)
}

var errSecurityKeysUnavailable = errors.New("vaults: security keys are not available on this Mac")

// EnrollSecurityKey registers the plugged-in security key as an unlock
// method of this installation, through the shared [Manager.EnrollMethod]
// flow. The method is global: it is not tied to a vault and opens nothing by
// itself. It only becomes part of how vaults open once [Manager.AddToRule]
// or [Manager.SetUnlockRule] puts it in a slot, and that needs the current
// rule. A spare key is registered the same way, under its own id.
func (m *Manager) EnrollSecurityKey(ctx context.Context, id, label string) error {
	if m.secKeys == nil {
		return errSecurityKeysUnavailable
	}
	return m.EnrollMethod(ctx, MethodFIDO2, id, label)
}

// provenByWrap says that sealing with this method already needed the live
// key, so setup need not ask the key a second time to prove the rule opens
// (a security key costs a touch, and a PIN, each time).
func (securityKey) provenByWrap() bool { return true }

type registeredKeysKey struct{}

// withRegisteredKeys tells a registration which security keys are already
// added (the records of this kind), so it can leave those keys out.
func withRegisteredKeys(ctx context.Context, recs []MethodRecord) context.Context {
	var cs []fido2.Credential
	for _, r := range recs {
		if r.Kind != MethodFIDO2 {
			continue
		}
		if c, err := parseSecurityKey(r); err == nil {
			cs = append(cs, c)
		}
	}
	return context.WithValue(ctx, registeredKeysKey{}, cs)
}

func registeredKeys(ctx context.Context) []fido2.Credential {
	cs, _ := ctx.Value(registeredKeysKey{}).([]fido2.Credential)
	return cs
}

// newKeyCtx names the key being registered or sealed, and says it is a backup
// when other keys are already added.
func newKeyCtx(ctx context.Context, name string) context.Context {
	ctx = fido2.WithKeyName(ctx, name)
	if len(registeredKeys(ctx)) > 0 {
		role := fido2.RoleNew
		if AfterSetup(ctx) {
			role = fido2.RoleBackup // the setup wizard's backup key
		}
		ctx = fido2.WithKeyRole(ctx, role)
	}
	return ctx
}
