//go:build fakes

package engine

import "context"

// testBuild: this is a test build, which can skip the recovery code's
// show-and-confirm step. Release builds have neither this file nor the skip.
const testBuild = true

// SetupRecoverySkip starts setup like [Engine.SetupRecovery] but does not
// show or ask for the recovery code: it is still made and sealed as usual, so
// the vault format is the same. TEST BUILDS ONLY (tag fakes).
func (e *Engine) SetupRecoverySkip(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	return e.vaults.BeginSetup(ctx, func(string) error { return nil }, func(string) error { return nil })
}
