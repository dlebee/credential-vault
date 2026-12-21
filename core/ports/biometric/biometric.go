// Package biometric is the port for asking the person at the machine to
// approve an action with biometrics. On macOS the dialog is Touch ID, drawn
// by the operating system, and Reason is the text it shows.
//
// The core depends only on this package. A release build supplies a real
// approver. Tests supply the fake in core/fakes/biometric, which is compiled
// only when the fakes build tag is set.
package biometric

import (
	"context"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// MaxReasonLen is the most Unicode code points Request.Reason may contain.
// The operating system shows the reason in full, so a longer value is
// rejected rather than cut down: a cut reason could hide the action.
const MaxReasonLen = 300

// maxReasonBytes is the most bytes a reason of MaxReasonLen code points can
// occupy in UTF-8. Longer inputs are rejected before they are scanned.
const maxReasonBytes = MaxReasonLen * utf8.UTFMax

// Result is how a biometric dialog ended.
//
// A call that returns a non-nil error did not produce a Result. The zero
// Result is unset and must not be treated as an approval.
type Result string

const (
	// Approved means the person authenticated and allowed the request.
	Approved Result = "approved"
	// Cancelled means the person dismissed the dialog.
	Cancelled Result = "cancelled"
	// TimedOut means the biometric prompt timed out before the person
	// answered. A context deadline is different: that comes back as an
	// error, because the caller withdrew the prompt.
	TimedOut Result = "timed-out"
	// Unavailable means this machine cannot prompt, for example because it
	// has no biometric sensor or none is enrolled.
	Unavailable Result = "unavailable"
)

// Availability is whether Touch ID can be used on this machine right now,
// found without showing a prompt.
type Availability string

const (
	// Available means a sensor is there and a fingerprint is enrolled.
	Available Availability = "available"
	// NotAvailable means no sensor, none paired (a keyboard without Touch
	// ID, a closed lid), or no fingerprint enrolled.
	NotAvailable Availability = "not-available"
	// LockedOut means too many failed attempts: macOS asks for the Mac
	// password before Touch ID works again.
	LockedOut Availability = "locked-out"
	// Unknown means the check could not be made. Callers must not read it
	// as either answer.
	Unknown Availability = "unknown"
)

// Checker reports Availability without a prompt. It is optional: an
// installation without one says Unknown.
type Checker interface {
	Availability(ctx context.Context) Availability
}

// Valid reports whether r is one of the four dialog outcomes.
func (r Result) Valid() bool {
	switch r {
	case Approved, Cancelled, TimedOut, Unavailable:
		return true
	default:
		return false
	}
}

// String returns the result text. An unset or unknown result is marked so
// logs cannot read it as an approval.
func (r Result) String() string {
	if r.Valid() {
		return string(r)
	}
	if r == "" {
		return "biometric.Result(unset)"
	}
	return fmt.Sprintf("biometric.Result(%q)", string(r))
}

// Request is one biometric prompt.
type Request struct {
	// Vault is the vault this action applies to. It may be empty when the
	// action is not for a vault, such as pairing a client. The dialog does
	// not show Vault on its own; every word the person must read belongs in
	// Reason.
	Vault string
	// Reason is the exact text the operating system shows in its dialog.
	Reason string
}

// Errors returned by Request.Validate, wrapped with context.
var (
	// ErrReasonEmpty means the reason has no text to show.
	ErrReasonEmpty = errors.New("reason is empty")
	// ErrReasonTooLong means the reason is longer than MaxReasonLen
	// characters, or longer than a MaxReasonLen-character string can be
	// in UTF-8.
	ErrReasonTooLong = errors.New("reason is longer than 300 characters")
	// ErrReasonUTF8 means the reason is not valid UTF-8.
	ErrReasonUTF8 = errors.New("reason is not valid UTF-8")
	// ErrReasonControl means the reason contains a character that must not
	// appear in the dialog: a Unicode control character, a bidirectional
	// override, or a line or paragraph separator.
	ErrReasonControl = errors.New("reason contains a control character")
)

// Approver asks the person at the machine to approve one request.
//
// Implementations show Request.Reason in the operating system's own dialog,
// unchanged. They call Request.Validate first and return that error without
// showing anything when it fails. When ctx is already done they return
// ctx.Err() without showing anything. When ctx ends while the dialog is up
// they dismiss it and return ctx.Err().
//
// A nil error means the dialog produced an answer and the Result is valid.
// Callers check the error before reading the Result.
type Approver interface {
	Approve(ctx context.Context, req Request) (Result, error)
}

// Validate checks that Reason can be shown in the operating system's dialog.
// Vault is not checked.
func (r Request) Validate() error {
	if err := checkReason(r.Reason); err != nil {
		return fmt.Errorf("biometric: %w", err)
	}
	return nil
}

func checkReason(reason string) error {
	if reason == "" {
		return ErrReasonEmpty
	}
	// A valid reason of MaxReasonLen code points is at most this many bytes.
	// Reject anything larger before walking it.
	if len(reason) > maxReasonBytes {
		return fmt.Errorf("reason is %d bytes: %w", len(reason), ErrReasonTooLong)
	}
	if !utf8.ValidString(reason) {
		return ErrReasonUTF8
	}
	n := 0
	for i, ch := range reason {
		n++
		if disallowed(ch) {
			return fmt.Errorf("reason contains a control character U+%04X at byte %d: %w", ch, i, ErrReasonControl)
		}
	}
	if n > MaxReasonLen {
		return fmt.Errorf("reason is %d characters: %w", n, ErrReasonTooLong)
	}
	return nil
}

// disallowed reports whether ch must not appear in a biometric dialog.
// Control characters can add a line or truncate the text. Bidirectional
// overrides and line separators can make the dialog show different words
// than the caller wrote. Zero-width joiners are allowed so emoji sequences
// in a reason still pass.
func disallowed(ch rune) bool {
	if unicode.IsControl(ch) {
		return true
	}
	switch ch {
	case '\u061C', '\u200E', '\u200F',
		'\u202A', '\u202B', '\u202C', '\u202D', '\u202E',
		'\u2066', '\u2067', '\u2068', '\u2069',
		'\u2028', '\u2029':
		return true
	default:
		return false
	}
}
