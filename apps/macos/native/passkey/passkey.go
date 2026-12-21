// Package passkey is the macOS implementation of the passkey port, over
// ASAuthorizationController. It needs the native library:
//
//	make -C apps/macos/native passkey
//
// A build without the associated-domains entitlement reports unavailable
// and shows nothing, so the method can be built in and stay dormant until
// the release is signed with the profile.
package passkey

import (
	"context"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/passkey"
)

// native is the cgo seam; tests replace it.
type native interface {
	available() (int32, string)
	register(ctx context.Context, rp, name string) ([]byte, int32, string)
	assert(ctx context.Context, rp string, id []byte, salts [][]byte) ([][]byte, int32, string)
}

// Passkey is the macOS passkey provider. It shows one system sheet at a
// time: a second request waits for the first, or ends with its context.
type Passkey struct {
	n    native
	once sync.Once
	sem  chan struct{}
}

// acquire waits for the one sheet slot. A nil or unset provider is
// unavailable, not a panic: a typed nil in an interface is not nil.
func (p *Passkey) acquire(ctx context.Context) (release func(), err error) {
	if p == nil || p.n == nil {
		return nil, port.ErrUnavailable
	}
	p.once.Do(func() { p.sem = make(chan struct{}, 1) })
	select {
	case p.sem <- struct{}{}:
		return func() { <-p.sem }, nil
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", port.ErrNotApproved, ctx.Err())
	}
}

// New returns the provider backed by the real system.
func New() *Passkey { return &Passkey{n: realNative{}} }

var _ port.Passkey = (*Passkey)(nil)

// Available implements port.Passkey. It never shows a sheet.
func (p *Passkey) Available(context.Context) error {
	if p == nil || p.n == nil {
		return port.ErrUnavailable
	}
	return mapCode(p.n.available())
}

// Register implements port.Passkey.
func (p *Passkey) Register(ctx context.Context, rp, name string) (port.Credential, error) {
	waiting.Notify()
	if rp == "" || name == "" {
		return port.Credential{}, errors.New("passkey: relying party and name are required")
	}
	if err := p.Available(ctx); err != nil {
		return port.Credential{}, err
	}
	release, err := p.acquire(ctx)
	if err != nil {
		return port.Credential{}, err
	}
	defer release()
	id, code, detail := p.n.register(ctx, rp, name)
	if err := mapCode(code, detail); err != nil {
		return port.Credential{}, err
	}
	return port.Credential{ID: id, RP: rp}, nil
}

// Assert implements port.Passkey.
func (p *Passkey) Assert(ctx context.Context, cred port.Credential, salts [][]byte, _ string) ([][]byte, error) {
	waiting.Notify()
	if len(salts) < 1 || len(salts) > 2 || len(cred.ID) == 0 || cred.RP == "" {
		return nil, errors.New("passkey: bad assert request")
	}
	for _, s := range salts {
		if len(s) == 0 {
			return nil, errors.New("passkey: empty salt")
		}
	}
	if err := p.Available(ctx); err != nil {
		return nil, err
	}
	release, err := p.acquire(ctx)
	if err != nil {
		return nil, err
	}
	defer release()
	out, code, detail := p.n.assert(ctx, cred.RP, cred.ID, salts)
	if err := mapCode(code, detail); err != nil {
		for _, o := range out {
			wipe(o)
		}
		return nil, err
	}
	return out, nil
}
