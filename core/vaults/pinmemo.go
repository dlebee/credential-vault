package vaults

import (
	"context"
	"sync"

	"github.com/dlebee/credential-vault/core/ports/fido2"
)

// A flow that touches a key several times (setup: register, then seal;
// adding a key: register, then seal) would ask for the PIN each time. A PIN
// memo on the context keeps the PIN, in memory, for that one flow only: the
// caller that starts the flow makes it and drops it when the flow ends.
type pinMemo struct {
	mu      sync.Mutex
	pin     string
	retries int // the key's tries left when the PIN was given
	ok      bool
}

type pinMemoKey struct{}

// WithKeyPINMemo returns a context under which a security key's PIN is asked
// once for the whole flow. Call done when the flow ends: it forgets the PIN.
// A wrong PIN is never reused: the key's tries drop, and the next ask goes
// to the person.
func WithKeyPINMemo(ctx context.Context) (context.Context, func()) {
	m := &pinMemo{}
	return context.WithValue(ctx, pinMemoKey{}, m), func() {
		m.mu.Lock()
		m.pin, m.ok = "", false
		m.mu.Unlock()
	}
}

// memoAsk wraps ask with the context's memo, if it has one.
// step names the touch that follows the PIN (StepRegister or StepSeal, or ""):
// a paced flow waits there, after the PIN and before the key is asked.
func memoAsk(ctx context.Context, ask fido2.PINFunc, step string) fido2.PINFunc {
	if ask == nil {
		return nil
	}
	m, _ := ctx.Value(pinMemoKey{}).(*pinMemo)
	if m == nil {
		return func(ctx context.Context, retries int) (string, error) {
			report(ctx, StepPIN, StateActive, "")
			p, err := ask(ctx, retries)
			report(ctx, StepPIN, StateDone, "")
			if err != nil {
				return p, err
			}
			return p, pace(ctx, step)
		}
	}
	return func(ctx context.Context, retries int) (string, error) {
		m.mu.Lock()
		if m.ok && retries >= m.retries {
			p := m.pin
			m.mu.Unlock()
			return p, pace(ctx, step)
		}
		m.mu.Unlock()
		report(ctx, StepPIN, StateActive, "")
		p, err := ask(ctx, retries)
		report(ctx, StepPIN, StateDone, "")
		if err != nil {
			return "", err
		}
		m.mu.Lock()
		m.pin, m.retries, m.ok = p, retries, true
		m.mu.Unlock()
		return p, pace(ctx, step)
	}
}

// plainAsk is ask without the flow's memo: unlocking with a key (the approval
// step) asks for that key's own PIN, which is not the PIN of the key being
// registered next. A paced flow then waits for the screen's countdown before
// the key is asked to confirm.
func plainAsk(ask fido2.PINFunc) fido2.PINFunc {
	if ask == nil {
		return nil
	}
	return func(ctx context.Context, retries int) (string, error) {
		report(ctx, StepApprovePIN, StateActive, "")
		p, err := ask(ctx, retries)
		report(ctx, StepApprovePIN, StateDone, "")
		if err != nil {
			return p, err
		}
		return p, pace(ctx, StepApprove)
	}
}
