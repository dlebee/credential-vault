package vaults

import (
	"context"
	"sync"
)

// Steps of adding an unlock method, as reported to a progress function.
const (
	StepApprove  = "approve"  // meet the current rule
	StepRegister = "register" // the new method registers itself (a security key: PIN, then a touch)
	StepSeal     = "seal"     // the new method seals the unlock (a security key: a second touch)
	StepPIN      = "pin"      // the key's PIN is being asked (inside register or seal)
)

// Step states.
const (
	StateActive = "active"
	StateDone   = "done"
	StateFailed = "failed"
	// StatePace means the flow is about to ask the key for a touch and waits
	// for the screen's go-ahead (a short countdown that says why).
	StatePace = "pace"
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
