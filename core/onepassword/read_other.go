//go:build !darwin

package onepassword

import "context"

// Supported reports whether the app can read from 1Password on this system.
const Supported = false

func runOp(context.Context, []string, int) ([]byte, error) { return nil, errOff }
