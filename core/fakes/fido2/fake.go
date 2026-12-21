//go:build fakes

// Package fido2 is a software security key for tests: no device, no CTAP,
// the same secrets rules as a real key (per-credential random, UV changes the
// secret, touch and PIN required, PIN retries). The libfido2 path is covered
// separately by apps/macos/native/fido2 against a CTAP-level virtual key.
package fido2

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/fido2"
)

type cred struct {
	id       []byte
	rp       string
	noUV, uv []byte
}

// Key is one fake key.
type Key struct {
	mu      sync.Mutex
	creds   []cred
	pin     string
	retries int
	// Plugged says whether the key is connected. Touch says whether the
	// user touches it. Both start true.
	Plugged, Touch bool
	// Touches counts touches asked of this key.
	Touches int
	// Ask, when set, decides each touch instead of Touch: an interactive
	// test bench asks the person. op is "register" or "unlock".
	Ask func(ctx context.Context, op string) bool
}

// touched asks for one touch. The key's mutex is held.
func (k *Key) touched(ctx context.Context, op string) bool {
	k.Touches++
	if k.Ask != nil {
		return k.Ask(ctx, op)
	}
	return k.Touch
}

// NewKey returns a plugged-in key that gets touched.
func NewKey() *Key { return &Key{Plugged: true, Touch: true, retries: 8} }

// SetPIN gives the key a PIN.
func (k *Key) SetPIN(pin string) { k.mu.Lock(); k.pin, k.retries = pin, 8; k.mu.Unlock() }

// Reset erases the key's credentials and PIN, like a factory reset.
func (k *Key) Reset() { k.mu.Lock(); k.creds, k.pin, k.retries = nil, "", 8; k.mu.Unlock() }

// Retries is the PIN retry counter.
func (k *Key) Retries() int { k.mu.Lock(); defer k.mu.Unlock(); return k.retries }

// Token is a set of fake keys, as a USB hub.
type Token struct{ Keys []*Key }

var _ port.Token = (*Token)(nil)

// New returns a token over keys.
func New(keys ...*Key) *Token { return &Token{Keys: keys} }

func (t *Token) plugged() []*Key {
	var out []*Key
	for _, k := range t.Keys {
		if k.Plugged {
			out = append(out, k)
		}
	}
	return out
}

func (t *Token) Present(context.Context) bool { return len(t.plugged()) > 0 }

func (k *Key) checkPIN(ctx context.Context, ask port.PINFunc) error {
	if k.pin == "" {
		return nil
	}
	if ask == nil {
		return port.ErrPINNeeded
	}
	for {
		if k.retries == 0 {
			return port.ErrPINBlocked
		}
		got, err := ask(ctx, k.retries)
		if err != nil {
			return port.ErrPINInvalid
		}
		if hmac.Equal([]byte(got), []byte(k.pin)) {
			k.retries = 8
			return nil
		}
		k.retries--
		if k.retries == 0 {
			return port.ErrPINBlocked
		}
	}
}

func (t *Token) Enroll(ctx context.Context, rp string, ask port.PINFunc) (port.Credential, error) {
	return t.EnrollExcluding(ctx, rp, ask, nil)
}

// EnrollExcluding registers a plugged-in key that holds none of the excluded
// credentials; if every plugged-in key holds one it is port.ErrAlreadyRegistered.
func (t *Token) EnrollExcluding(ctx context.Context, rp string, ask port.PINFunc, exclude []port.Credential) (port.Credential, error) {
	if err := ctx.Err(); err != nil {
		return port.Credential{}, fmt.Errorf("%w: %w", port.ErrNotTouched, err)
	}
	ks := t.plugged()
	if len(ks) == 0 {
		return port.Credential{}, port.ErrNoKey
	}
	var k *Key
	for _, cand := range ks {
		if !cand.holdsAny(rp, exclude) {
			k = cand
			break
		}
	}
	if k == nil {
		return port.Credential{}, port.ErrAlreadyRegistered
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	uv := k.pin != ""
	if err := k.checkPIN(ctx, ask); err != nil {
		return port.Credential{}, err
	}
	if !k.touched(ctx, "register") {
		return port.Credential{}, port.ErrNotTouched
	}
	c := cred{id: make([]byte, 48), rp: rp, noUV: make([]byte, 32), uv: make([]byte, 32)}
	rand.Read(c.id)
	rand.Read(c.noUV)
	rand.Read(c.uv)
	k.creds = append(k.creds, c)
	return port.Credential{ID: append([]byte{}, c.id...), UV: uv}, nil
}

func (t *Token) Secret(ctx context.Context, rp string, c port.Credential, ask port.PINFunc, salt []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("%w: %w", port.ErrNotTouched, err)
	}
	if len(salt) != port.SaltLen {
		return nil, port.ErrNoCredential
	}
	ks := t.plugged()
	if len(ks) == 0 {
		return nil, port.ErrNoKey
	}
	for _, k := range ks {
		k.mu.Lock()
		var found *cred
		for i := range k.creds {
			if hmac.Equal(k.creds[i].id, c.ID) && k.creds[i].rp == rp {
				found = &k.creds[i]
			}
		}
		if found == nil {
			k.mu.Unlock()
			continue
		}
		if c.UV {
			if err := k.checkPIN(ctx, ask); err != nil {
				k.mu.Unlock()
				return nil, err
			}
		}
		if !k.touched(ctx, "unlock") {
			k.mu.Unlock()
			return nil, port.ErrNotTouched
		}
		cr := found.noUV
		if c.UV {
			cr = found.uv
		}
		m := hmac.New(sha256.New, cr)
		m.Write(salt)
		k.mu.Unlock()
		return m.Sum(nil), nil
	}
	return nil, port.ErrNoCredential
}

// holdsAny reports whether the key holds one of the credentials for rp.
func (k *Key) holdsAny(rp string, cs []port.Credential) bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, c := range cs {
		for i := range k.creds {
			if hmac.Equal(k.creds[i].id, c.ID) && k.creds[i].rp == rp {
				return true
			}
		}
	}
	return false
}

// PresentOther reports whether a plugged-in key holds none of the credentials.
func (t *Token) PresentOther(ctx context.Context, rp string, exclude []port.Credential) bool {
	for _, k := range t.plugged() {
		if !k.holdsAny(rp, exclude) {
			return true
		}
	}
	return false
}
