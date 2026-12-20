package main

// Sleep and lock notifications that lock every vault when
// general.lockOnSleep is on. The names match AppKit and the
// distributed notification the brief lists.
const (
	NotifyWillSleep       = "NSWorkspaceWillSleepNotification"
	NotifyScreensDidSleep = "NSWorkspaceScreensDidSleepNotification"
	NotifyScreenIsLocked  = "com.apple.screenIsLocked"
)

// ShouldLockOnSleep reports whether event should lock every vault.
// Unknown events never lock. The setting is general.lockOnSleep.
func ShouldLockOnSleep(event string, lockOnSleep bool) bool {
	if !lockOnSleep {
		return false
	}
	switch event {
	case NotifyWillSleep, NotifyScreensDidSleep, NotifyScreenIsLocked:
		return true
	default:
		return false
	}
}
