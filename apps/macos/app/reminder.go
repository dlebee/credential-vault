package main

import (
	"encoding/json"
	"sync"
)

var (
	reminderMu sync.Mutex
	onReminder func()
)

// SetReminderHandler is called when the bridge pushes vault.reminder.
// The macOS shell uses it to bring the buddy panel forward. Tests
// leave it nil or install a recorder.
func SetReminderHandler(fn func()) {
	reminderMu.Lock()
	onReminder = fn
	reminderMu.Unlock()
}

// IsReminderMessage reports whether msg is a vault.reminder push.
func IsReminderMessage(msg []byte) bool {
	var peek struct {
		Event string `json:"event"`
	}
	if err := json.Unmarshal(msg, &peek); err != nil {
		return false
	}
	return peek.Event == "vault.reminder"
}

func notifyReminder() {
	reminderMu.Lock()
	fn := onReminder
	reminderMu.Unlock()
	if fn != nil {
		fn()
	}
}
