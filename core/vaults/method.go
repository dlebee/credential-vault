package vaults

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/biometric"

	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// MethodTouchID is the kind of the Touch ID method: a Secure Enclave key
// bound to the current fingerprints, through the [sealer.Sealer] port.
const MethodTouchID = "touchid"

// Method is one way to open a share of a vault's disk key. Methods are built
// into the app; plugins never provide one. A Method holds no per-vault
// state: what it needs per installation is a [MethodRecord] in
// identity.json, and per vault an option in the vault's rule.
type Method interface {
	// Kind names the method, as stored in identity.json.
	Kind() string
	// Prompt says how this method's operating system prompt behaves.
	Prompt() PromptOptions
	// Wrap seals share for rec. It does not prompt when the method can seal
	// with a public key (Touch ID).
	Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error)
	// Unwrap opens a sealed share. It shows the method's prompt with reason.
	Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error)
	// Usable reports, without a prompt, whether rec can still work at all.
	// A Touch ID key is not usable after the fingerprints changed. A method
	// that is only out of reach for now (a security key not plugged in)
	// is usable: recovery must not run just because it is unplugged.
	Usable(ctx context.Context, rec MethodRecord) bool
	// Forget removes what the method keeps outside the data folder (the
	// Secure Enclave key). A key that is already gone is not an error.
	Forget(ctx context.Context, rec MethodRecord) error
}

// PromptOptions are per method, so a method that changes how the system
// sheet behaves changes it here and nowhere else.
type PromptOptions struct {
	// PasswordFallback offers "Use Password…" in the system sheet. Touch ID
	// says false: the native sealer and approver set localizedFallbackTitle
	// to "" (apps/macos/native/sealer, apps/macos/native/biometric). A Mac
	// password method says true and passes it through to them.
	PasswordFallback bool
	// ShowsReason says the method's own prompt shows the reason word for
	// word (the Touch ID sheet does). A method that cannot (a security key
	// has no screen; the passkey sheet shows only the site) is preceded by
	// a native confirmation that shows it when it approves an action.
	ShowsReason bool
	// Name is how the app names the method to the person, in a sentence:
	// "Waiting for Touch ID", "Unlock with Mac password", "Add with
	// security key". The UI takes it from here; it has no names of its own.
	Name string
}

// MethodRecord is a method registered for this installation, stored in
// identity.json. ID is what a vault's rule names. Key is the sealer key for
// methods that have one.
type MethodRecord struct {
	ID   string     `json:"id"`
	Kind string     `json:"kind"`
	Key  keyRefDisk `json:"key"`
	// Added is when the method was registered (empty for older records).
	Added string `json:"added,omitempty"`
	// MAC is made with the state key over what names the method's key
	// (methodrecord.go). Nothing is sealed for a record without a valid
	// one.
	MAC string `json:"mac,omitempty"`
}

func (r MethodRecord) sealerRef() sealer.KeyRef { return r.Key.ref() }

// errNoRecordedKey means a method that seals with a public key has none
// recorded: its record was written before public keys were kept and the
// installation's settings have not been confirmed since.
var errNoRecordedKey = errors.New("vaults: this unlock method has no recorded public key, so nothing is sealed for it. Unlock a vault once to confirm this installation's unlock settings, then try again")

// sealerWrap seals share to the public key in rec, never to whatever key
// the sealer has stored under rec's id: that store is a folder any program
// of the user can write, and sealing asks nobody.
func sealerWrap(ctx context.Context, s sealer.Sealer, rec MethodRecord, share []byte) ([]byte, error) {
	if rec.Key.PublicKey == "" {
		return nil, errNoRecordedKey
	}
	return s.Wrap(ctx, rec.sealerRef(), share)
}

// sealerUnwrap opens sealed with rec's key. When the sealer can name the
// public key the unwrap used, proved is told: it is how a record written
// before public keys were kept gets its key from a use the person approved
// and not from a file.
func sealerUnwrap(ctx context.Context, s sealer.Sealer, rec MethodRecord, sealed []byte, reason string, proved func(keyID, publicKey string)) ([]byte, error) {
	p, ok := s.(sealer.KeyProver)
	if !ok {
		return s.Unwrap(ctx, rec.sealerRef(), sealed, reason)
	}
	plain, pub, err := p.UnwrapKey(ctx, rec.sealerRef(), sealed, reason)
	if err == nil && proved != nil && pub != "" {
		proved(rec.Key.ID, pub)
	}
	return plain, err
}

// sealerUsable is Usable for a sealer key: a one-byte probe is sealed (and
// discarded); only a deleted key or a fingerprint change makes that fail. A
// record without a public key cannot seal, so its stored key is looked up
// instead.
func sealerUsable(ctx context.Context, s sealer.Sealer, rec MethodRecord) bool {
	var err error
	if rec.Key.PublicKey != "" {
		_, err = s.Wrap(ctx, rec.sealerRef(), []byte{0})
	} else if p, ok := s.(sealer.KeyProver); ok {
		_, err = p.StoredPublicKey(ctx, rec.sealerRef())
	}
	return !errors.Is(err, sealer.ErrKeyInvalidated) && !errors.Is(err, sealer.ErrUnknownKey)
}

// sealerStoredKey is the public key the sealer has stored for rec.
func sealerStoredKey(ctx context.Context, s sealer.Sealer, rec MethodRecord) (string, error) {
	p, ok := s.(sealer.KeyProver)
	if !ok {
		return "", errors.New("vaults: this sealer cannot name a stored public key")
	}
	return p.StoredPublicKey(ctx, rec.sealerRef())
}

// keyed is the part of a Method whose records carry a public key.
type keyed interface {
	// storedKey returns the public key the method's store holds for rec,
	// without a prompt. Nothing proves it.
	storedKey(ctx context.Context, rec MethodRecord) (string, error)
}

// touchID adapts the existing sealer port: the Secure Enclave key wraps
// with its public key and unwraps after a fresh Touch ID approval.
type touchID struct {
	s sealer.Sealer
	// check reports the sensor without a prompt; nil when this build has
	// no checker (then adding is offered and the system says if it can't).
	check biometric.Checker
	// proved is told the public key each approved unwrap used.
	proved func(keyID, publicKey string)
}

// Available says, without a prompt, whether a Touch ID key can be made and
// used on this Mac now. It makes touchID an [Enroller], so someone who set
// up with the Mac password (or a key) can add Touch ID later.
func (t touchID) Available(ctx context.Context) error {
	if t.check == nil {
		return nil
	}
	switch t.check.Availability(ctx) {
	case biometric.NotAvailable:
		return notAddable("No Touch ID on this Mac", false, errors.New("vaults: Touch ID: no sensor, or no fingerprint enrolled"))
	case biometric.LockedOut:
		return notAddable("Touch ID is locked; unlock your Mac with its password", false, errors.New("vaults: Touch ID: locked after too many tries"))
	}
	return nil
}

// Enroll makes a new Touch ID enclave key under id, as setup does. It does
// not prompt: the key is first used when [Manager.AddToRule] checks the rule.
func (t touchID) Enroll(ctx context.Context, id, _ string) (MethodRecord, error) {
	if err := t.Available(ctx); err != nil {
		return MethodRecord{}, err
	}
	if id == "" {
		return MethodRecord{}, errors.New("vaults: Touch ID needs a method id")
	}
	ref, err := t.s.CreateKey(ctx, SealerLabel)
	if err != nil {
		return MethodRecord{}, fmt.Errorf("vaults: Touch ID: create key: %w", err)
	}
	return MethodRecord{ID: id, Kind: MethodTouchID, Key: refDisk(ref)}, nil
}

func (touchID) Kind() string { return MethodTouchID }
func (touchID) Prompt() PromptOptions {
	return PromptOptions{PasswordFallback: false, ShowsReason: true, Name: "Touch ID"}
}

func (t touchID) Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	return sealerWrap(ctx, t.s, rec, share)
}

func (t touchID) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	return sealerUnwrap(ctx, t.s, rec, sealed, reason, t.proved)
}

// Usable: only a deleted key or a fingerprint change makes it false.
func (t touchID) Usable(ctx context.Context, rec MethodRecord) bool {
	return sealerUsable(ctx, t.s, rec)
}

func (t touchID) storedKey(ctx context.Context, rec MethodRecord) (string, error) {
	return sealerStoredKey(ctx, t.s, rec)
}

func (t touchID) Forget(ctx context.Context, rec MethodRecord) error {
	if rec.Key.ID == "" {
		return nil
	}
	if err := t.s.Delete(ctx, rec.sealerRef()); err != nil && !errors.Is(err, sealer.ErrUnknownKey) {
		return err
	}
	return nil
}

// methods returns the built-in methods for this manager, by kind.
func (m *Manager) methods() map[string]Method {
	out := map[string]Method{MethodTouchID: touchID{s: m.sealer, check: m.touchCheck, proved: m.noteProved}}
	if m.passkey != nil {
		out[MethodPasskey] = passkeyMethod{p: m.passkey, rp: m.passkeyRP}
	}
	if m.secKeys != nil {
		out[MethodFIDO2] = securityKey{tok: m.secKeys, ask: m.secKeyPIN}
	}
	if m.macPw != nil {
		out[MethodMacPassword] = macPassword{s: m.sealer, keys: m.macPw, proved: m.noteProved}
	}
	for k, v := range m.testMethods {
		out[k] = v
	}
	return out
}
