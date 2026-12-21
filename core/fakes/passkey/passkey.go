//go:build fakes

// Package passkey is a software passkey authenticator for tests (build tag
// fakes). The PRF is HMAC-SHA256 over a per-credential secret, like a real
// authenticator: same credential and same salt give the same bytes.
package passkey

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/passkey"
)

// Authenticator is an in-memory passkey provider.
type Authenticator struct {
	mu          sync.Mutex
	approve     bool
	unavailable bool
	noPRF       bool
	drift       bool
	sheets      int
	secrets     map[string][]byte
}

var _ port.Passkey = (*Authenticator)(nil)

// New returns an authenticator that approves every sheet.
func New() *Authenticator {
	return &Authenticator{approve: true, secrets: map[string][]byte{}}
}

// SetApprove sets whether the next sheets are approved.
func (a *Authenticator) SetApprove(ok bool) { a.mu.Lock(); a.approve = ok; a.mu.Unlock() }

// SetUnavailable makes Available fail, like a build without the entitlement.
func (a *Authenticator) SetUnavailable(v bool) { a.mu.Lock(); a.unavailable = v; a.mu.Unlock() }

// SetNoPRF makes Register and Assert report no PRF support.
func (a *Authenticator) SetNoPRF(v bool) { a.mu.Lock(); a.noPRF = v; a.mu.Unlock() }

// SetDrift makes the same credential and salt return different bytes, the
// way a second sharing path was seen to behave. Turning it off restores them.
func (a *Authenticator) SetDrift(v bool) { a.mu.Lock(); a.drift = v; a.mu.Unlock() }

// Sheets is how many system sheets were shown.
func (a *Authenticator) Sheets() int { a.mu.Lock(); defer a.mu.Unlock(); return a.sheets }

// Available implements port.Passkey.
func (a *Authenticator) Available(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.unavailable {
		return port.ErrUnavailable
	}
	return nil
}

// Register implements port.Passkey.
func (a *Authenticator) Register(ctx context.Context, rp, name string) (port.Credential, error) {
	if err := a.Available(ctx); err != nil {
		return port.Credential{}, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sheets++
	if !a.approve {
		return port.Credential{}, port.ErrNotApproved
	}
	if a.noPRF {
		return port.Credential{}, port.ErrNoPRF
	}
	id, sec := make([]byte, 32), make([]byte, 32)
	if _, err := rand.Read(id); err != nil {
		return port.Credential{}, err
	}
	if _, err := rand.Read(sec); err != nil {
		return port.Credential{}, err
	}
	a.secrets[string(id)] = sec
	return port.Credential{ID: id, RP: rp}, nil
}

// Assert implements port.Passkey.
func (a *Authenticator) Assert(ctx context.Context, c port.Credential, salts [][]byte, _ string) ([][]byte, error) {
	if err := a.Available(ctx); err != nil {
		return nil, err
	}
	if len(salts) < 1 || len(salts) > 2 {
		return nil, errors.New("passkey: one or two salts")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.sheets++
	if !a.approve {
		return nil, port.ErrNotApproved
	}
	sec, ok := a.secrets[string(c.ID)]
	if !ok || a.noPRF {
		return nil, port.ErrNoPRF
	}
	out := make([][]byte, len(salts))
	for i, s := range salts {
		h := hmac.New(sha256.New, sec)
		h.Write([]byte("webauthn-prf"))
		h.Write(s)
		if a.drift {
			h.Write([]byte("other path"))
		}
		out[i] = h.Sum(nil)
	}
	return out, nil
}
