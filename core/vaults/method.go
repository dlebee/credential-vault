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
}

func (r MethodRecord) sealerRef() sealer.KeyRef { return r.Key.ref() }

// touchID adapts the existing sealer port: the Secure Enclave key wraps
// with its public key and unwraps after a fresh Touch ID approval.
type touchID struct {
	s sealer.Sealer
	// check reports the sensor without a prompt; nil when this build has
	// no checker (then adding is offered and the system says if it can't).
	check biometric.Checker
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
	return MethodRecord{ID: id, Kind: MethodTouchID, Key: keyRefDisk{ID: ref.ID, Label: ref.Label}}, nil
}

func (touchID) Kind() string { return MethodTouchID }
func (touchID) Prompt() PromptOptions {
	return PromptOptions{PasswordFallback: false, ShowsReason: true, Name: "Touch ID"}
}

func (t touchID) Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	return t.s.Wrap(ctx, rec.sealerRef(), share)
}

func (t touchID) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	return t.s.Unwrap(ctx, rec.sealerRef(), sealed, reason)
}

// Usable wraps a one-byte probe: only a deleted key or a fingerprint change
// makes that fail. The probe ciphertext is discarded.
func (t touchID) Usable(ctx context.Context, rec MethodRecord) bool {
	_, err := t.s.Wrap(ctx, rec.sealerRef(), []byte{0})
	return !errors.Is(err, sealer.ErrKeyInvalidated) && !errors.Is(err, sealer.ErrUnknownKey)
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
	out := map[string]Method{MethodTouchID: touchID{s: m.sealer, check: m.touchCheck}}
	if m.passkey != nil {
		out[MethodPasskey] = passkeyMethod{p: m.passkey, rp: m.passkeyRP}
	}
	if m.secKeys != nil {
		out[MethodFIDO2] = securityKey{tok: m.secKeys, ask: m.secKeyPIN}
	}
	if m.macPw != nil {
		out[MethodMacPassword] = macPassword{s: m.sealer, keys: m.macPw}
	}
	for k, v := range m.testMethods {
		out[k] = v
	}
	return out
}
