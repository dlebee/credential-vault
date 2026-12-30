//go:build !darwin

package onepassword

import "context"

// Supported reports whether the app can read from 1Password on this system.
const Supported = false

func findOp(context.Context) (string, error) { return "", errOff }

func inSession(func(context.Context) (string, error)) func(context.Context) (runner, func()) {
	return func(context.Context) (runner, func()) {
		return func(context.Context, []string, int) ([]byte, error) { return nil, errOff }, func() {}
	}
}
