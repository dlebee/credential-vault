package statemac

import "context"

type gateKey struct{}

// WithGate returns ctx carrying check. An unlock started with this ctx
// runs check right after Touch ID, once the state key is in memory and
// before the vault starts, and fails if check fails. The MCP server uses
// it to check the pairing that asked, which it could not check before
// the key was in memory.
func WithGate(ctx context.Context, check func() error) context.Context {
	if check == nil {
		return ctx
	}
	prev, _ := ctx.Value(gateKey{}).(func() error)
	return context.WithValue(ctx, gateKey{}, func() error {
		if prev != nil {
			if err := prev(); err != nil {
				return err
			}
		}
		return check()
	})
}

// RunGate runs the check carried by ctx, if any.
func RunGate(ctx context.Context) error {
	if ctx == nil {
		return nil
	}
	if fn, ok := ctx.Value(gateKey{}).(func() error); ok && fn != nil {
		return fn()
	}
	return nil
}
