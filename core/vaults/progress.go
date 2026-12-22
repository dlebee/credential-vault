package vaults

import (
	"context"

	"github.com/dlebee/credential-vault/core/ports/fido2"
	"sync"
	"time"
)

// Steps of adding an unlock method, as reported to a progress function.
const (
	StepApprove  = "approve"  // meet the current rule
	StepRegister = "register" // the new method registers itself (a security key: PIN, then a touch)
	StepSeal     = "seal"     // the new method seals the unlock (a security key: a second touch)
	StepPIN      = "pin"      // the key's PIN is being asked (inside register or seal)
	// StepSwap: before a security key is registered, wait for the person to
	// plug it in (a backup: a different key from the ones already added).
	StepSwap = "swap"
	// StepApprovePIN is the PIN of the key that approves (the current one).
	StepApprovePIN = "approve-pin"
)

// Step states.
const (
	StateActive = "active"
	StateDone   = "done"
	StateFailed = "failed"
	// StatePace means the flow is about to ask the key for a touch and waits
	// for the screen's go-ahead (a short countdown that says why).
	StatePace = "pace"
	// StateWait means the step waits for something the person does (plug in a key).
	StateWait = "wait"
)

// Progress is one change in an add flow: which step, and its state. Err is a
// plain reason when a step failed.
type Progress struct {
	Step  string
	State string
	Err   string
}

type progressKey struct{}

// WithProgress returns a context whose add and setup flows report each step.
func WithProgress(ctx context.Context, fn func(Progress)) context.Context {
	return context.WithValue(ctx, progressKey{}, fn)
}

func report(ctx context.Context, step, state, errText string) {
	if fn, _ := ctx.Value(progressKey{}).(func(Progress)); fn != nil {
		fn(Progress{Step: step, State: state, Err: errText})
	}
}

// stepped runs fn as one step: active, then done or failed.
func stepped(ctx context.Context, step string, fn func() error) error {
	report(ctx, step, StateActive, "")
	err := fn()
	if err != nil {
		report(ctx, step, StateFailed, err.Error())
		return err
	}
	report(ctx, step, StateDone, "")
	return nil
}

// A pacer lets a screen hold back each touch request until the person has
// read why it is coming: the flow reports StatePace for the step and waits
// for fn to return. Only flows run with [WithPacer] wait; headless callers
// are never held.
type pacer struct {
	fn   func(ctx context.Context, step string) error
	mu   sync.Mutex
	done map[string]bool
}

type pacerKey struct{}

// WithPacer returns a context under which the touch steps of an add or setup
// wait for fn (once per step, so a retried PIN does not start another wait).
func WithPacer(ctx context.Context, fn func(ctx context.Context, step string) error) context.Context {
	return context.WithValue(ctx, pacerKey{}, &pacer{fn: fn, done: map[string]bool{}})
}

// pace holds before the touch of step, if the flow is paced and has not yet
// waited for this step.
func pace(ctx context.Context, step string) error {
	p, _ := ctx.Value(pacerKey{}).(*pacer)
	if p == nil || step == "" {
		return nil
	}
	p.mu.Lock()
	seen := p.done[step]
	p.done[step] = true
	p.mu.Unlock()
	if seen {
		return nil
	}
	report(ctx, step, StatePace, "")
	return p.fn(ctx, step)
}

type gateKey struct{}

// WithGate gives flows under ctx a channel the screen uses to say "go on"
// (Continue) while a step waits for the person.
func WithGate(ctx context.Context, gate <-chan struct{}) context.Context {
	return context.WithValue(ctx, gateKey{}, gate)
}

func gateOf(ctx context.Context) <-chan struct{} {
	g, _ := ctx.Value(gateKey{}).(<-chan struct{})
	return g
}

// awaitKey holds, for a screen that can say Continue, until a security key
// that can be added is plugged in (checked a few times a second): any key when
// none is added yet, else one that is not in existing. Continue goes on
// without that check, but only with a key plugged in. Without a gate (no
// screen) it does not wait: registering then says what is missing.
func awaitKey(ctx context.Context, step string, tok fido2.Token, existing []fido2.Credential) error {
	gate := gateOf(ctx)
	if gate == nil || tok == nil {
		return nil
	}
	ready := func() bool {
		if ex, ok := tok.(fido2.Excluder); ok {
			return ex.PresentOther(ctx, fido2RP, existing)
		}
		return tok.Present(ctx)
	}
	if ready() {
		report(ctx, step, StateDone, "")
		return nil
	}
	report(ctx, step, StateWait, "")
	t := time.NewTicker(400 * time.Millisecond)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if ready() {
				report(ctx, step, StateDone, "")
				return nil
			}
		case <-gate:
			if !tok.Present(ctx) {
				report(ctx, step, StateWait, "")
				continue
			}
			report(ctx, step, StateDone, "")
			return nil
		case <-ctx.Done():
			report(ctx, step, StateFailed, ctx.Err().Error())
			return ctx.Err()
		}
	}
}
