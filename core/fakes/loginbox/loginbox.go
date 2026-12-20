//go:build fakes

// Package loginbox is a fake throwaway login box for tests. In token mode
// it plays the box and the person: it seals Token to the vault key it was
// given, exactly as the real box does, and hands the sealed message over.
package loginbox

import (
	"encoding/base64"
	"encoding/json"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/spec/sealbox"
)

// Box is the fake. The zero value is not available; set Avail.
type Box struct {
	mu sync.Mutex
	// Avail is what Available reports.
	Avail bool
	// Token is what the person pastes in a token-mode box. Empty closes
	// the box without sending, like Cancel.
	Token string
	// Tamper changes the sealed message before it is handed over.
	Tamper bool

	opened  []port.Request
	tokens  []port.TokenRequest
	results []error
	closed  func()
}

var _ port.Box = (*Box)(nil)

// Available reports Avail.
func (b *Box) Available() bool { b.mu.Lock(); defer b.mu.Unlock(); return b.Avail }

// Open records req.
func (b *Box) Open(req port.Request, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	b.mu.Lock()
	b.opened = append(b.opened, req)
	b.closed = closed
	b.mu.Unlock()
	return nil
}

// OpenToken records req, then seals Token and hands it to sealed (or
// closes when Token is empty), from another goroutine like the real box.
func (b *Box) OpenToken(req port.TokenRequest, sealed func([]byte) error, closed func()) error {
	if err := req.Validate(); err != nil {
		return err
	}
	b.mu.Lock()
	b.tokens = append(b.tokens, req)
	b.closed = closed
	token, tamper := b.Token, b.Tamper
	b.mu.Unlock()
	go func() {
		if token == "" {
			b.Close()
			return
		}
		key, err := base64.StdEncoding.DecodeString(req.Key)
		if err != nil {
			b.result(err)
			b.Close()
			return
		}
		m, err := sealbox.Seal(key, req.Label, []byte(token))
		if err != nil {
			b.result(err)
			b.Close()
			return
		}
		if tamper {
			m.Label += "x"
		}
		msg, _ := json.Marshal(m)
		err = sealed(msg)
		b.result(err)
		if err != nil {
			b.Close()
		}
	}()
	return nil
}

func (b *Box) result(err error) {
	b.mu.Lock()
	b.results = append(b.results, err)
	b.mu.Unlock()
}

// Close calls the closed callback once.
func (b *Box) Close() {
	b.mu.Lock()
	c := b.closed
	b.closed = nil
	b.mu.Unlock()
	if c != nil {
		c()
	}
}

// TokenRequests returns the token-mode requests so far.
func (b *Box) TokenRequests() []port.TokenRequest {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]port.TokenRequest(nil), b.tokens...)
}

// Results returns what sealed returned to the box each time.
func (b *Box) Results() []error {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]error(nil), b.results...)
}
