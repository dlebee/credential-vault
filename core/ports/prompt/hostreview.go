package prompt

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// MaxReviewHosts is the most addresses one HostReview may list.
const MaxReviewHosts = 64

// MaxReviewReason is the most characters of the plugin's reason a
// HostReview may carry.
const MaxReviewReason = 512

// ErrUnavailable means this prompter cannot show the window, for example
// because it runs headless. The caller must then show the same facts
// another way, never skip them.
var ErrUnavailable = errors.New("prompt: this window cannot be shown here")

// HostReview is a list of network addresses a plugin asks the vault to
// allow, shown in full in a window the app draws before one Touch ID.
// The plugin cannot draw or change this window.
type HostReview struct {
	// Vault is the vault the addresses would be allowed in.
	Vault string
	// Plugin is the plugin's display name.
	Plugin string
	// Hosts are the lines to list, one address per line, in order. A
	// line may carry a short note after the address, such as which
	// plugin listed it.
	Hosts []string
	// Reason is the plugin's own words. The window labels it as such.
	Reason string
	// Fingerprint is a short code for this exact list. The Touch ID text
	// that follows names the same code.
	Fingerprint string
}

// Validate checks that the review can be shown.
func (r HostReview) Validate() error {
	if err := checkField(r.Vault, "vault"); err != nil {
		return err
	}
	if err := checkField(r.Plugin, "plugin"); err != nil {
		return err
	}
	if err := checkField(r.Fingerprint, "fingerprint"); err != nil {
		return err
	}
	if len(r.Hosts) == 0 || len(r.Hosts) > MaxReviewHosts {
		return fmt.Errorf("prompt: review lists %d addresses, want 1 to %d", len(r.Hosts), MaxReviewHosts)
	}
	for _, h := range r.Hosts {
		if err := checkField(h, "address"); err != nil {
			return err
		}
	}
	if strings.TrimSpace(r.Reason) != "" {
		if utf8.RuneCountInString(r.Reason) > MaxReviewReason {
			return fmt.Errorf("prompt: reason is longer than %d characters", MaxReviewReason)
		}
		for _, c := range r.Reason {
			if c == utf8.RuneError || unicode.IsControl(c) {
				return errors.New("prompt: reason contains a control character")
			}
		}
	}
	return nil
}

// HostReviewer is an optional Prompter capability: a window that lists
// every address with Continue and Cancel. ReviewHosts returns nil on
// Continue, ErrCancelled on Cancel, and ErrUnavailable when it cannot
// show the window here.
type HostReviewer interface {
	ReviewHosts(ctx context.Context, r HostReview) error
}
