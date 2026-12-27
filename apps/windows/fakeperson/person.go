//go:build fakes

// Package fakeperson answers the app's own windows in tests, where nobody is
// at the PC. It is never in a release.
package fakeperson

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"github.com/dlebee/credential-vault/core/ports/prompt"
)

// Person answers the app's own windows.
type Person struct {
	mu       sync.Mutex
	Code     []byte
	Secret   string
	PINs     map[string]string // by the key's name in the question
	reasons  []string
	Pairing  string
	Declines bool
	// Refuses declines only the questions with this in them.
	Refuses string
}

func (p *Person) AskSecret(_ context.Context, r prompt.Request) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reasons = append(p.reasons, r.Reason)
	return []byte(p.Secret), nil
}

func (p *Person) ShowRecoveryCode(_ context.Context, code []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Code = append([]byte(nil), code...)
	return nil
}

func (p *Person) AskRecoveryCode(context.Context) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]byte(nil), p.Code...), nil
}

func (p *Person) CheckRecoveryCode(_ context.Context, code []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if string(code) != string(p.Code) {
		return prompt.ErrMismatch
	}
	return nil
}

func (p *Person) ShowPairingCode(_ context.Context, _ string, code []byte) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.Pairing = string(code)
	return nil
}

func (p *Person) ConfirmApproval(_ context.Context, r prompt.ConfirmRequest) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.reasons = append(p.reasons, r.Reason)
	if p.Declines || p.Refuses != "" && strings.Contains(r.Reason, p.Refuses) {
		return prompt.ErrCancelled
	}
	return nil
}

// ShowReason is host.Prompts'.
func (p *Person) ShowReason(ctx context.Context, r prompt.ConfirmRequest) (context.Context, func()) {
	during, done := context.WithCancel(ctx)
	if p.ConfirmApproval(ctx, r) != nil {
		done()
	}
	return during, done
}

func (p *Person) ReviewHosts(context.Context, prompt.HostReview) error { return nil }

func (p *Person) AskPIN(_ context.Context, r prompt.PINRequest) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for name, pin := range p.PINs {
		if strings.Contains(r.Reason, "“"+name+"”") {
			return []byte(pin), nil
		}
	}
	return nil, fmt.Errorf("whose PIN? %s", r.Reason)
}

// Asked reports whether a reason with what in it was shown.
func (p *Person) Asked(what string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, r := range p.reasons {
		if strings.Contains(r, what) {
			return true
		}
	}
	return false
}

// Reasons is every reason shown so far.
func (p *Person) Reasons() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.reasons...)
}
