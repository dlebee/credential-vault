// Package prompt is the port for the app's native secure prompt.
//
// plugin.wasm asks for a secret with askSecret. The engine shows this
// prompt and writes the typed bytes straight to a daemon channel. The
// bytes are never returned to plugin.wasm.
//
// The recovery code unlocks every vault, so it is shown and typed only
// in native app windows, never in the web view.
//
// The core depends only on this package. A release build supplies a real
// prompt. Tests supply the fake in core/fakes/prompt, compiled only with
// the fakes build tag.
package prompt

import (
	"context"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// MaxFieldLen is the most Unicode code points one request field may contain.
const MaxFieldLen = 300

// ErrCancelled means the person dismissed the prompt. The engine returns
// {"result":"cancelled"} to plugin.wasm.
var ErrCancelled = errors.New("prompt cancelled")

// ErrMismatch means CheckRecoveryCode was answered with words that do
// not match the recovery code.
var ErrMismatch = errors.New("recovery code check did not match")

// ErrChoose means the person pressed the Request.Choose button instead of
// giving the secret.
var ErrChoose = errors.New("prompt: the person wants to choose it")

// Request is one secure prompt.
type Request struct {
	// Vault is the vault the secret is for.
	Vault string
	// Plugin is the plugin display name shown on the prompt.
	Plugin string
	// Reason is why the plugin asked.
	Reason string
	// Label is the field name shown above the input, such as "token".
	Label string
	// Choose is the title of a button next to the field, such as "Choose
	// from 1Password…", or "" for none. Pressing it is ErrChoose. A prompter
	// without a Picker leaves it out.
	Choose string
}

// Validate reports whether the request can be shown.
func (r Request) Validate() error {
	if err := checkField(r.Vault, "vault"); err != nil {
		return err
	}
	if err := checkField(r.Plugin, "plugin"); err != nil {
		return err
	}
	if err := checkField(r.Reason, "reason"); err != nil {
		return err
	}
	if err := checkField(r.Label, "label"); err != nil {
		return err
	}
	if r.Choose != "" {
		if err := checkField(r.Choose, "choose button"); err != nil {
			return err
		}
	}
	return nil
}

func checkField(s, name string) error {
	if s == "" {
		return fmt.Errorf("prompt: %s is empty", name)
	}
	if utf8.RuneCountInString(s) > MaxFieldLen {
		return fmt.Errorf("prompt: %s is longer than %d characters", name, MaxFieldLen)
	}
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return fmt.Errorf("prompt: %s contains a control character", name)
		}
	}
	return nil
}

// Prompter shows the native secure prompt and returns the typed bytes.
//
// AskSecret returns ErrCancelled when the person dismisses the dialog, and
// ErrChoose when they press the Choose button.
// The caller owns the returned slice and should wipe it after writing it
// to the daemon. A nil context is an error.
//
// ShowRecoveryCode shows the recovery code once in a native sheet. The
// code stays hidden until the person asks to show it, and Continue stays
// disabled until they confirm they wrote it down. AskRecoveryCode is the
// native secure entry for that code. CheckRecoveryCode asks for two
// randomly chosen words of the code and returns nil only when both
// match. The caller owns the slice AskRecoveryCode returns and should
// wipe it after use.
//
// ShowPairingCode shows an MCP pairing code once in a native sheet.
// The code is never returned over the UI bridge. name is the paired
// app. Cancel is ErrCancelled.
type Prompter interface {
	AskSecret(ctx context.Context, req Request) ([]byte, error)
	ShowRecoveryCode(ctx context.Context, code []byte) error
	AskRecoveryCode(ctx context.Context) ([]byte, error)
	CheckRecoveryCode(ctx context.Context, code []byte) error
	ShowPairingCode(ctx context.Context, name string, code []byte) error
}
