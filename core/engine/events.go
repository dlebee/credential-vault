package engine

import (
	"context"
	"time"

	"github.com/dlebee/credential-vault/core/vaults"
)

// EventKind is the kind of an engine event.
type EventKind string

const (
	// EventVault is a vault lifecycle change from core/vaults.
	EventVault EventKind = "vault"
	// EventReminder is the unlock-window reminder.
	EventReminder EventKind = "reminder"
	// EventView means a plugin view should be reloaded.
	EventView EventKind = "view"
	// EventApprovalPending means an MCP app started a Touch ID prompt.
	EventApprovalPending EventKind = "approval.pending"
	// EventApprovalDone means that MCP Touch ID prompt has ended.
	EventApprovalDone EventKind = "approval.done"
	// EventRules means the vault's network rules changed outside the page
	// that shows them: a rule ended, or a paired app's rule was approved.
	EventRules EventKind = "rules"
	// EventUnlockStep is one step of adding an unlock method or of setup:
	// Reason is the step ("approve", "register", "seal", "pin"), State is
	// active, done or failed, Error is a plain reason when it failed.
	EventUnlockStep EventKind = "unlock.step"
	// EventSecurityKeyStep is one step of adding a security key to an
	// installation that is set up (its own flow, apart from setup): Reason is
	// the step (approve, approve-pin, plug, pin, register, seal).
	EventSecurityKeyStep EventKind = "securitykey.step"
)

// Event is one UI notification.
type Event struct {
	Kind   EventKind `json:"kind"`
	Vault  string    `json:"vault"`
	Plugin string    `json:"plugin,omitempty"`
	State  string    `json:"state,omitempty"`
	Until  time.Time `json:"until,omitempty"`
	Time   time.Time `json:"time"`
	App    string    `json:"app,omitempty"`
	Reason string    `json:"reason,omitempty"`
	// Error is a plain reason for a failed unlock step.
	Error string `json:"error,omitempty"`
	// Done and Total carry install progress (bytes or items).
	Done  int64 `json:"done,omitempty"`
	Total int64 `json:"total,omitempty"`
}

// LogLine is one bounded plugin or engine log record.
type LogLine struct {
	Time    time.Time `json:"time"`
	Vault   string    `json:"vault"`
	Plugin  string    `json:"plugin"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// Events carries vault state changes, reminders, and plugin view invalidations.
// The newest event is dropped when the buffer is full.
func (e *Engine) Events() <-chan Event {
	if e == nil {
		return nil
	}
	return e.events
}

func (e *Engine) emit(ev Event) {
	if e == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = e.clock.Now().UTC()
	}
	select {
	case e.events <- ev:
	default:
	}
}

func (e *Engine) watchVaults(ctx context.Context) {
	ch := e.vaults.Events()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			switch ev.Kind {
			case vaults.EventReminder:
				e.emit(Event{Kind: EventReminder, Vault: ev.Name, Until: ev.Until, Time: ev.Time, State: "open"})
			case vaults.EventLocked:
				e.clearKeyTokens()
				_ = e.teardown(ev.Name, false)
				e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "locked", Time: ev.Time, Until: ev.Until})
			case vaults.EventUnlocked:
				e.expireRules(ev.Name)
				e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "open", Time: ev.Time, Until: ev.Until})
			case vaults.EventDestroyed:
				e.clearKeyTokens()
				_ = e.teardown(ev.Name, false)
				e.stopChannels(ev.Name)
				e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "destroyed", Time: ev.Time})
			}
		}
	}
}

func (e *Engine) appendLog(line LogLine) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if line.Time.IsZero() {
		line.Time = e.clock.Now().UTC()
	}
	e.logs = append(e.logs, line)
	if len(e.logs) > logRing {
		e.logs = e.logs[len(e.logs)-logRing:]
	}
}

// Logs returns a copy of the bounded log ring.
func (e *Engine) Logs() []LogLine {
	if e == nil {
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	out := make([]LogLine, len(e.logs))
	copy(out, e.logs)
	return out
}

// clearKeyTokens wipes the security keys' held PIN/UV auth tokens: after a lock
// the next approval asks for the PIN again.
func (e *Engine) clearKeyTokens() {
	if e != nil && e.keyTokens != nil {
		e.keyTokens.Clear()
	}
}
