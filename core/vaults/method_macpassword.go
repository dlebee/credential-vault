package vaults

import (
	"context"
	"errors"
	"fmt"

	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// MethodMacPassword is the kind of the Mac password method: a Secure
// Enclave key whose every use is approved with this Mac's login password
// in the system sheet. Like every method it is global: anyone who knows
// the login password can meet a rule it is in, for every vault.
const MethodMacPassword = "macpassword"

// macPassword is the Method for the Mac password. It makes its key through
// the sealer's optional [sealer.PasswordKeys] part and then uses the same
// sealer as Touch ID: Wrap with the public key and no prompt, Unwrap after
// the system sheet, which shows the reason word for word.
type macPassword struct {
	s    sealer.Sealer
	keys sealer.PasswordKeys
	// proved is told the public key each approved unwrap used.
	proved func(keyID, publicKey string)
}

func (macPassword) Kind() string { return MethodMacPassword }

// Prompt keeps the system's "Use Password…" and shows the reason.
func (macPassword) Prompt() PromptOptions {
	return PromptOptions{PasswordFallback: true, ShowsReason: true, Name: "Mac password"}
}

func (p macPassword) Wrap(ctx context.Context, rec MethodRecord, share []byte) ([]byte, error) {
	return sealerWrap(ctx, p.s, rec, share)
}

func (p macPassword) Unwrap(ctx context.Context, rec MethodRecord, sealed []byte, reason string) ([]byte, error) {
	return sealerUnwrap(ctx, p.s, rec, sealed, reason, p.proved)
}

// Usable, as for Touch ID: only a key that is gone or no longer valid
// makes it false.
func (p macPassword) Usable(ctx context.Context, rec MethodRecord) bool {
	return sealerUsable(ctx, p.s, rec)
}

func (p macPassword) storedKey(ctx context.Context, rec MethodRecord) (string, error) {
	return sealerStoredKey(ctx, p.s, rec)
}

func (p macPassword) Forget(ctx context.Context, rec MethodRecord) error {
	if rec.Key.ID == "" {
		return nil
	}
	if err := p.s.Delete(ctx, rec.sealerRef()); err != nil && !errors.Is(err, sealer.ErrUnknownKey) {
		return err
	}
	return nil
}

// Available says, without a prompt, whether a password key can be made on
// this Mac now. It makes macPassword an [Enroller].
func (p macPassword) Available(ctx context.Context) error {
	if p.keys == nil {
		return notAddable("", true, errMacPasswordUnavailable)
	}
	if err := p.keys.PasswordAvailable(ctx); err != nil {
		reason := "Can't be added right now"
		if errors.Is(err, sealer.ErrNoPassword) {
			reason = "This Mac has no login password"
		}
		return notAddable(reason, false, fmt.Errorf("vaults: Mac password: %w", err))
	}
	return nil
}

// Enroll makes a new password key under id. It does not prompt: the key
// is first used when [Manager.AddToRule] (or setup) checks the rule. label
// is only a display name; the key itself carries [SealerLabel].
func (p macPassword) Enroll(ctx context.Context, id, _ string) (MethodRecord, error) {
	if err := p.Available(ctx); err != nil {
		return MethodRecord{}, err
	}
	if id == "" {
		return MethodRecord{}, errors.New("vaults: the Mac password needs a method id")
	}
	ref, err := p.keys.CreatePasswordKey(ctx, SealerLabel)
	if err != nil {
		return MethodRecord{}, fmt.Errorf("vaults: Mac password: create key: %w", err)
	}
	return MethodRecord{ID: id, Kind: MethodMacPassword, Key: refDisk(ref)}, nil
}

var errMacPasswordUnavailable = errors.New("vaults: the Mac password is not available in this build")
