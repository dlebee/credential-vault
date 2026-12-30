//go:build fakes

package onepassword

import "context"

// NewWithOp returns the bridge with another program in place of 1Password's
// op, started the same way but without the signature check. For tests.
func NewWithOp(settings func() Settings, op string) *Bridge {
	b := New(settings)
	b.run = func(ctx context.Context, args []string, max int) ([]byte, error) {
		return runInTerminal(ctx, op, args, opEnv(), max)
	}
	return b
}
