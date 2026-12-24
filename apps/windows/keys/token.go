package keys

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/waiting"
)

// Token is core/ports/fido2 over a Desk.
type Token struct {
	desk Desk
	st   store
	// confirm shows why an approval is asked. Windows' own key window cannot.
	confirm func(ctx context.Context, reason string) error
	mu      sync.Mutex // one prompt at a time
}

var (
	_ port.Token    = (*Token)(nil)
	_ port.Excluder = (*Token)(nil)
)

// NewToken returns the security keys. dir is private to the service.
func NewToken(desk Desk, dir string, confirm func(ctx context.Context, reason string) error) *Token {
	return &Token{desk: desk, st: store{dir}, confirm: confirm}
}

func portErr(err error) error {
	for from, to := range map[error]error{
		ErrNone: port.ErrNoKey, ErrOther: port.ErrNoCredential, ErrTimeout: port.ErrNotTouched,
		ErrExcluded: port.ErrAlreadyRegistered, ErrNoSecret: port.ErrNoHMACSecret, ErrBlocked: port.ErrPINBlocked,
	} {
		if errors.Is(err, from) {
			return to
		}
	}
	if errors.Is(err, ErrCancelled) {
		return fmt.Errorf("%w: %w", port.ErrNotTouched, port.ErrDeclined)
	}
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return fmt.Errorf("%w: %w", port.ErrNotTouched, err)
	}
	return err
}

// withPIN runs op, and again with the PIN while the desk says it needs one.
func withPIN(ctx context.Context, ask port.PINFunc, op func(pin string) error) error {
	pin := ""
	for {
		err := op(pin)
		var need ErrPIN
		if !errors.As(err, &need) {
			return portErr(err)
		}
		if ask == nil {
			return port.ErrPINNeeded
		}
		if pin, err = ask(ctx, need.Retries); err != nil {
			return fmt.Errorf("%w: %w", port.ErrPINInvalid, err)
		}
	}
}

// Present implements port.Token.
func (t *Token) Present(ctx context.Context) bool {
	return t.desk.Ready(ctx, Key, "", nil) == nil
}

// PresentOther implements port.Excluder.
func (t *Token) PresentOther(ctx context.Context, rp string, exclude []port.Credential) bool {
	return t.desk.Ready(ctx, Key, rp, ids(exclude)) == nil
}

func ids(cs []port.Credential) [][]byte {
	var out [][]byte
	for _, c := range cs {
		out = append(out, c.ID)
	}
	return out
}

// Enroll implements port.Token.
func (t *Token) Enroll(ctx context.Context, rp string, ask port.PINFunc) (port.Credential, error) {
	return t.EnrollExcluding(ctx, rp, ask, nil)
}

// EnrollExcluding implements port.Excluder.
func (t *Token) EnrollExcluding(ctx context.Context, rp string, ask port.PINFunc, exclude []port.Credential) (port.Credential, error) {
	waiting.Notify()
	t.mu.Lock()
	defer t.mu.Unlock()
	r := MakeRequest{Kind: Key, RP: rp, User: "Credential Vault", ClientData: clientData("webauthn.create", rp), Exclude: ids(exclude)}
	var out MakeResult
	err := withPIN(ctx, ask, func(pin string) (err error) {
		r.PIN = pin
		out, err = t.desk.Make(ctx, r)
		return err
	})
	if err != nil {
		return port.Credential{}, err
	}
	id, pub, uv, err := made(out.AuthData, rp)
	if err != nil {
		return port.Credential{}, err
	}
	if _, err := t.st.add(record{Kind: Key, RP: rp, ID: id, Pub: pub, UV: uv}); err != nil {
		return port.Credential{}, err
	}
	return port.Credential{ID: id, UV: uv}, nil
}

// Secret implements port.Token.
func (t *Token) Secret(ctx context.Context, rp string, c port.Credential, ask port.PINFunc, salt []byte) ([]byte, error) {
	waiting.Notify()
	if len(c.ID) == 0 || len(salt) != port.SaltLen {
		return nil, errors.New("keys: a credential and a 32-byte salt are needed")
	}
	rec, err := t.st.load(c.ID)
	if errors.Is(err, os.ErrNotExist) {
		return nil, port.ErrNoCredential
	}
	if err != nil {
		return nil, err
	}
	if rec.Kind != Key || rec.RP != rp {
		return nil, port.ErrNoCredential
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if why := port.Reason(ctx); why != "" && t.confirm != nil {
		if err := t.confirm(ctx, why); err != nil {
			return nil, fmt.Errorf("%w: %w", port.ErrNotTouched, err)
		}
	}
	r := GetRequest{Kind: Key, RP: rp, ID: c.ID, UV: rec.UV, Salt: salt}
	var out GetResult
	err = withPIN(ctx, ask, func(pin string) (err error) {
		r.PIN, r.ClientData = pin, clientData("webauthn.get", rp) // each try its own challenge
		out, err = t.desk.Get(ctx, r)
		return err
	})
	if err != nil {
		return nil, err
	}
	defer clear(out.Secret)
	if err := checkSigned(r, out, rec.Pub); err != nil {
		return nil, err
	}
	return rec.mix(out.Secret, "key")
}
