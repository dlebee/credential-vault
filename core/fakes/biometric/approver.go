//go:build fakes

// Package biometric is a scripted biometric approver for tests.
//
// It implements the biometric port. Release builds leave this file out:
// every source file that defines the fake carries the fakes build tag, and
// scripts/check-nofakes.sh fails the build if a binary linked without that
// tag contains this package.
package biometric

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/biometric"
)

// Approver is a fake Touch ID. Each Approve call shows one Request and
// returns the next scripted Result. An empty script returns Cancelled.
//
// Approver is safe for concurrent use. Do not copy it.
type Approver struct {
	mu       sync.Mutex
	queue    []port.Result
	shown    []port.Request
	delay    time.Duration
	onPrompt func(port.Request)
}

// ErrBadResult means a value passed to Script is not one of the port's
// four results.
var ErrBadResult = errors.New("script result is not a biometric result")

// New returns an approver with an empty script. Approve then returns
// Cancelled until results are scripted.
func New() *Approver { return &Approver{} }

var _ port.Approver = (*Approver)(nil)

// Script appends results to the queue. Approve consumes them in order, one
// per dialog that is shown. When the queue is empty, Approve returns
// Cancelled. Script is all or nothing: if any result is invalid, the queue
// is left unchanged.
func (a *Approver) Script(results ...port.Result) error {
	if a == nil {
		return errors.New("biometric: script: nil approver")
	}
	for _, r := range results {
		if !r.Valid() {
			return fmt.Errorf("biometric: script: %s: %w", r, ErrBadResult)
		}
	}
	a.mu.Lock()
	a.queue = append(a.queue, results...)
	a.mu.Unlock()
	return nil
}

// SetDelay waits d after a dialog is shown and before its result is
// returned. A zero delay returns as soon as the result is taken from the
// queue. The same delay applies to every subsequent Approve call.
func (a *Approver) SetDelay(d time.Duration) error {
	if a == nil {
		return errors.New("biometric: delay: nil approver")
	}
	if d < 0 {
		return fmt.Errorf("biometric: delay %s is negative", d)
	}
	a.mu.Lock()
	a.delay = d
	a.mu.Unlock()
	return nil
}

// SetOnPrompt registers fn, called after a request is recorded and before
// the delay, without the approver's lock held. fn may read Requests and
// Queued and may cancel the context passed to Approve. fn must not call
// Approve and must not panic. A nil fn clears the hook.
func (a *Approver) SetOnPrompt(fn func(port.Request)) error {
	if a == nil {
		return errors.New("biometric: prompt hook: nil approver")
	}
	a.mu.Lock()
	a.onPrompt = fn
	a.mu.Unlock()
	return nil
}

// Requests returns a copy of every request that was shown, in the order
// the dialogs opened. A request that failed validation, or whose context
// was already done, was not shown and is absent.
func (a *Approver) Requests() []port.Request {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]port.Request, len(a.shown))
	copy(out, a.shown)
	return out
}

// Queued reports how many scripted results are still waiting.
func (a *Approver) Queued() int {
	if a == nil {
		return 0
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.queue)
}

// Approve shows req when the request is valid and ctx is still active,
// then returns the next scripted result. An empty script returns Cancelled.
//
// The scripted result is reserved when the dialog is shown. If ctx ends
// during the delay, that result is discarded and Approve returns ctx.Err():
// two prompts must not share one scripted answer. A context that is already
// done, and a reason that fails validation, leave the queue untouched and
// record nothing.
func (a *Approver) Approve(ctx context.Context, req port.Request) (port.Result, error) {
	if a == nil {
		return "", errors.New("biometric: approve: nil approver")
	}
	if ctx == nil {
		return "", errors.New("biometric: approve: nil context")
	}
	if err := req.Validate(); err != nil {
		return "", fmt.Errorf("approve: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("biometric: approve: %w", err)
	}

	a.mu.Lock()
	a.shown = append(a.shown, req)
	result := port.Cancelled
	if len(a.queue) > 0 {
		result = a.queue[0]
		a.queue = a.queue[1:]
	}
	delay := a.delay
	hook := a.onPrompt
	a.mu.Unlock()

	if hook != nil {
		hook(req)
	}

	if delay > 0 {
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			return "", fmt.Errorf("biometric: approve: %w", ctx.Err())
		case <-timer.C:
		}
	}
	if err := ctx.Err(); err != nil {
		return "", fmt.Errorf("biometric: approve: %w", err)
	}
	return result, nil
}
