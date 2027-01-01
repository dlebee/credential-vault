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
	// EventList means the list of vaults should be read again: the person
	// changed their order, or a tool now uses another vault.
	EventList EventKind = "list"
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

func (e *Engine) now() time.Time {
	if e.clock == nil {
		return time.Now().UTC()
	}
	return e.clock.Now().UTC()
}

func (e *Engine) emit(ev Event) {
	if e == nil {
		return
	}
	if ev.Time.IsZero() {
		ev.Time = e.now()
	}
	if ev.Kind == EventVault || ev.Kind == EventView {
		e.followSoon()
	}
	select {
	case e.events <- ev:
	default:
	}
}

// watchVaults acts on vault events. Each vault's events are handled in
// order, in a goroutine of their own, so closing one vault never holds up
// another's.
func (e *Engine) watchVaults(ctx context.Context) {
	ch := e.vaults.Events()
	// tails holds, per vault, a channel closed when its latest event has
	// been handled.
	tails := map[string]chan struct{}{}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			if ev.Kind == vaults.EventLocked || ev.Kind == vaults.EventDestroyed {
				e.clearKeyTokens()
			}
			prev, done := tails[ev.Name], make(chan struct{})
			tails[ev.Name] = done
			go func() {
				defer close(done)
				if prev != nil {
					<-prev
				}
				e.onVaultEvent(ev)
			}()
		}
	}
}

func (e *Engine) onVaultEvent(ev vaults.Event) {
	switch ev.Kind {
	case vaults.EventReminder:
		e.emit(Event{Kind: EventReminder, Vault: ev.Name, Until: ev.Until, Time: ev.Time, State: "open"})
	case vaults.EventLocked:
		e.endUnlock(ev.Name, false)
		_ = e.teardown(ev.Name, false)
		e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "locked", Time: ev.Time, Until: ev.Until})
	case vaults.EventUnlocked:
		e.expireRules(ev.Name)
		e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "open", Time: ev.Time, Until: ev.Until})
	case vaults.EventDestroyed:
		e.endUnlock(ev.Name, false)
		_ = e.teardown(ev.Name, false)
		e.stopChannels(ev.Name)
		e.emit(Event{Kind: EventVault, Vault: ev.Name, State: "destroyed", Time: ev.Time})
	}
}

// reconcileEvery is the longest a vault's machine can outlive its window
// when the event that says it locked was lost: the vault manager drops an
// event when nobody has read the ones before it.
const reconcileEvery = 30 * time.Second

func (e *Engine) reconcileLoop(ctx context.Context) {
	tick := time.NewTicker(reconcileEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			e.reconcile()
		}
	}
}

// reconcile closes every running vault whose window the vault manager no
// longer reports open. An unlock that is under way is left alone. For the
// others it tells Kevaso Admin's daemon again what its switch is on for: one
// that stopped and started again is off.
func (e *Engine) reconcile() {
	e.mu.Lock()
	var running []string
	for name := range e.open {
		if e.starting[name] == nil {
			running = append(running, name)
		}
	}
	e.mu.Unlock()
	if len(running) == 0 {
		return
	}
	list, err := e.vaults.List()
	if err != nil {
		return
	}
	open := map[string]bool{}
	for _, v := range list {
		if string(v.State) == "open" {
			open[v.Name] = true
		}
	}
	for _, name := range running {
		if open[name] {
			go e.kevasoAdminRetell(name, e.kevasoAdminTell(context.Background(), name))
			continue
		}
		e.clearKeyTokens()
		go func() {
			_ = e.teardown(name, true)
			e.emit(Event{Kind: EventVault, Vault: name, State: "locked"})
		}()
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
