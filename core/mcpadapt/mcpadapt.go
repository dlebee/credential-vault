// Package mcpadapt holds what every adapter from the vault engine to
// mcp.Engine does the same way: turning the engine's errors into the ones
// the MCP server knows, and keeping the "an app asked" banner honest. The
// macOS app, the Windows host and the scenario tests each have their own
// adapter type; the decisions are here so they cannot drift apart.
package mcpadapt

import (
	"context"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
)

// notApproved maps an approval that was not given: one that ran out of
// time is mcp.ErrTimeout, any other mcp.ErrDenied. Which of the two it was
// is only in the error as the name of the prompt's result, in the app
// approver's spelling or the key store's. Both count the same against an
// app; the difference is the word it is answered with.
func notApproved(err error) error {
	if msg := err.Error(); strings.Contains(msg, string(biometric.TimedOut)) || strings.Contains(msg, "("+string(sealer.TimedOut)+")") {
		return mcp.ErrTimeout
	}
	return mcp.ErrDenied
}

// UnlockError is the error of an unlock a paired app asked for
// (engine.UnlockAfterApproval) as the MCP server takes it. Refusals are
// told apart by what the error is, never by its text: a prompt that was
// declined, cancelled, left alone or not answered by the chosen method is
// a refusal whichever unlock method it was. An error with no meaning of
// its own becomes mcp.ErrFailed, so its text does not reach the app.
func UnlockError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, engine.ErrUnlockInProgress), errors.Is(err, engine.ErrSuperseded):
		return mcp.ErrBusy
	case errors.Is(err, vaults.ErrNotFound):
		return mcp.ErrNoVault
	case errors.Is(err, vaults.ErrNotInRule):
		return mcp.ErrBadMethod
	case errors.Is(err, vaults.ErrNotApproved), errors.Is(err, vaults.ErrChosenMethod), errors.Is(err, vaults.ErrRuleNotMet):
		return notApproved(err)
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	}
	return mcp.ErrFailed
}

// ExtendError is UnlockError for engine.Extend: a vault that is locked,
// or locks before the answer, is mcp.ErrLocked.
func ExtendError(err error) error {
	if errors.Is(err, vaults.ErrLocked) {
		return mcp.ErrLocked
	}
	return UnlockError(err)
}

// RuleError is the error of engine.AddRule as the MCP server takes it. An
// error that is none of these is returned as it is: the rule store's own
// words about a host or a time limit it does not take, which come before
// any prompt.
func RuleError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, rules.ErrBlocked):
		return mcp.ErrRuleBlocked
	case errors.Is(err, rules.ErrNotApproved), errors.Is(err, vaults.ErrNotApproved),
		errors.Is(err, vaults.ErrChosenMethod), errors.Is(err, vaults.ErrRuleNotMet):
		return notApproved(err)
	}
	return err
}

// RemoveRule removes the rule by asked for through remove, which is the
// engine's RemoveAskedRule. A rule is the pairing's by its id; one
// recorded before ids were kept has only the name, and is matched by it.
func RemoveRule(remove func(vault, host, who string) error, vault, host string, by mcp.Caller) error {
	err := errors.New("mcpadapt: no pairing")
	for _, who := range []string{by.ID, by.Name} {
		if who == "" {
			continue
		}
		if err = remove(vault, host, who); err == nil {
			return nil
		}
		if !errors.Is(err, rules.ErrNoRule) {
			break
		}
	}
	if errors.Is(err, rules.ErrNoRule) || errors.Is(err, rules.ErrBlocked) {
		return mcp.ErrNoRule
	}
	return err
}

// BannerDelay is how long an approval must have been waiting before its
// banner is shown. An unlock the engine turns away because another one is
// under way comes back well within it, so it never shows a banner for a
// prompt that is not its own.
const BannerDelay = 100 * time.Millisecond

// Banner shows the page's "an app asked" banner for the approvals paired
// apps ask for, one vault at a time. The banner of a vault belongs to the
// approval that claimed it: another app's request for the same vault gets
// no banner and is told the vault is busy, and only the owner takes its
// banner down. Pending and Done are the engine's ApprovalPending and
// ApprovalDone.
type Banner struct {
	Pending func(vault, app, reason string)
	Done    func(vault string)
	// Delay replaces BannerDelay when it is not zero.
	Delay time.Duration

	mu sync.Mutex
	up map[string]*claim
}

type claim struct {
	timer *time.Timer
	shown bool
	ended bool
}

// Begin claims vault's banner for one approval of app. ok is false while
// another approval of the vault holds it. end takes the banner down, if
// it was shown, and gives the vault back; it may be called more than once.
func (b *Banner) Begin(vault, app, reason string) (end func(), ok bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.up == nil {
		b.up = map[string]*claim{}
	}
	if b.up[vault] != nil {
		return func() {}, false
	}
	c := &claim{}
	b.up[vault] = c
	delay := b.Delay
	if delay <= 0 {
		delay = BannerDelay
	}
	c.timer = time.AfterFunc(delay, func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if c.ended {
			return
		}
		c.shown = true
		if b.Pending != nil {
			b.Pending(vault, app, reason)
		}
	})
	return func() {
		b.mu.Lock()
		defer b.mu.Unlock()
		if c.ended {
			return
		}
		c.ended = true
		c.timer.Stop()
		if b.up[vault] == c {
			delete(b.up, vault)
		}
		if c.shown && b.Done != nil {
			b.Done(vault)
		}
	}, true
}
