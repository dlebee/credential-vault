//go:build fakes

package main

import (
	"context"
	"errors"
	"sync"
	"time"

	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// gateBio waits until a Touch ID answer is scripted, then delegates to
// the fake approver. Seed code scripts the inner fake before calling the
// engine, so those prompts do not wait.
type gateBio struct {
	inner *biofake.Approver
	mu    sync.Mutex
	wake  chan struct{}
}

func newGateBio(inner *biofake.Approver) *gateBio {
	return &gateBio{inner: inner, wake: make(chan struct{})}
}

func (g *gateBio) ping() {
	g.mu.Lock()
	close(g.wake)
	g.wake = make(chan struct{})
	g.mu.Unlock()
}

func (g *gateBio) waitCh() <-chan struct{} {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.wake
}

// Script queues Touch ID answers and wakes a waiting Approve.
func (g *gateBio) Script(results ...biometric.Result) error {
	if err := g.inner.Script(results...); err != nil {
		return err
	}
	g.ping()
	return nil
}

// Approve implements biometric.Approver. It waits until a result is queued.
func (g *gateBio) Approve(ctx context.Context, req biometric.Request) (biometric.Result, error) {
	if g == nil || g.inner == nil {
		return "", errors.New("cv-uitest: nil approver")
	}
	if ctx == nil {
		return "", errors.New("cv-uitest: nil context")
	}
	for g.inner.Queued() == 0 {
		ch := g.waitCh()
		if g.inner.Queued() > 0 {
			break
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-ch:
		case <-time.After(20 * time.Millisecond):
		}
	}
	return g.inner.Approve(ctx, req)
}

// Requests returns every Touch ID dialog that was shown.
func (g *gateBio) Requests() []biometric.Request {
	return g.inner.Requests()
}

// sealBridge adapts the biometric gate to the sealer port.
type sealBridge struct{ a biometric.Approver }

func (b sealBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

// gatePrompt waits until a secret or recovery answer is scripted.
type gatePrompt struct {
	inner *promptfake.Prompter
	mu    sync.Mutex
	sec   chan promptfake.Answer
	rec   chan promptfake.Answer
}

func newGatePrompt(inner *promptfake.Prompter) *gatePrompt {
	return &gatePrompt{
		inner: inner,
		sec:   make(chan promptfake.Answer, 8),
		rec:   make(chan promptfake.Answer, 8),
	}
}

// ScriptSecret queues the next native secure-prompt answer.
func (g *gatePrompt) ScriptSecret(ans promptfake.Answer) {
	g.sec <- ans
}

// ScriptRecovery queues the next native recovery-prompt answer.
func (g *gatePrompt) ScriptRecovery(ans promptfake.Answer) {
	g.rec <- ans
}

// AskSecret implements prompt.Prompter.
func (g *gatePrompt) AskSecret(ctx context.Context, req prompt.Request) ([]byte, error) {
	if g == nil || g.inner == nil {
		return nil, errors.New("cv-uitest: nil prompt")
	}
	if ctx == nil {
		return nil, errors.New("cv-uitest: nil context")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case ans := <-g.sec:
		if err := g.inner.Script(ans); err != nil {
			return nil, err
		}
		return g.inner.AskSecret(ctx, req)
	}
}

// ShowRecoveryCode implements prompt.Prompter.
func (g *gatePrompt) ShowRecoveryCode(ctx context.Context, code []byte) error {
	return g.inner.ShowRecoveryCode(ctx, code)
}

// AskRecoveryCode implements prompt.Prompter.
func (g *gatePrompt) AskRecoveryCode(ctx context.Context) ([]byte, error) {
	if g == nil || g.inner == nil {
		return nil, errors.New("cv-uitest: nil prompt")
	}
	if ctx == nil {
		return nil, errors.New("cv-uitest: nil context")
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case ans := <-g.rec:
		if err := g.inner.ScriptRecovery(ans); err != nil {
			return nil, err
		}
		return g.inner.AskRecoveryCode(ctx)
	}
}

// CheckRecoveryCode implements prompt.Prompter. Setup checks the backup
// in a native sheet; the harness matches unless a test scripts otherwise.
func (g *gatePrompt) CheckRecoveryCode(ctx context.Context, code []byte) error {
	if g == nil || g.inner == nil {
		return errors.New("cv-uitest: nil prompt")
	}
	return g.inner.CheckRecoveryCode(ctx, code)
}

// ShowPairingCode implements prompt.Prompter. The harness confirms unless
// a test asks the inner fake to cancel.
func (g *gatePrompt) ShowPairingCode(ctx context.Context, name string, code []byte) error {
	if g == nil || g.inner == nil {
		return errors.New("cv-uitest: nil prompt")
	}
	return g.inner.ShowPairingCode(ctx, name, code)
}

// ShownCodes returns copies of every recovery code the engine showed.
func (g *gatePrompt) ShownCodes() [][]byte {
	return g.inner.ShownCodes()
}

// ShownPairingCodes returns copies of every MCP pairing code the fake
// native sheet showed.
func (g *gatePrompt) ShownPairingCodes() [][]byte {
	return g.inner.ShownPairingCodes()
}

// Requests returns every secret dialog that was shown.
func (g *gatePrompt) Requests() []prompt.Request {
	return g.inner.Requests()
}
