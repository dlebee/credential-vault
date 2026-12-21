package vaults

import "context"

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
