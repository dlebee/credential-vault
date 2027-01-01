//go:build windows

package engine

import (
	"context"
	"errors"
)

// wranglerHookupFile is what the switch edits, as the approval names it.
const wranglerHookupFile = "your environment variables"

// On Windows the settings are the person's own environment variables, which
// new terminals of every kind get. The window sets them: the service has an
// account, and an environment, of its own.

func (e *Engine) wranglerOn(ctx context.Context, _, base, token string) error {
	if e.wranglerEnv == nil {
		return errors.New("this build of the app cannot set environment variables")
	}
	return e.wranglerEnv(ctx, base, token)
}

func (e *Engine) wranglerOff(ctx context.Context, _ string) error {
	if e.wranglerEnv == nil {
		return nil
	}
	return e.wranglerEnv(ctx, "", "")
}

// wranglerSetHold is not known here: the service does not read the person's
// environment.
func (e *Engine) wranglerSetHold() string { return "" }
