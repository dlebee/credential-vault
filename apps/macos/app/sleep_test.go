package main

import "testing"

func TestShouldLockOnSleep(t *testing.T) {
	events := []string{NotifyWillSleep, NotifyScreensDidSleep, NotifyScreenIsLocked}
	for _, ev := range events {
		if !ShouldLockOnSleep(ev, true) {
			t.Fatalf("%s with lockOnSleep true should lock", ev)
		}
		if ShouldLockOnSleep(ev, false) {
			t.Fatalf("%s with lockOnSleep false must not lock", ev)
		}
	}
	if ShouldLockOnSleep("NSWorkspaceDidWakeNotification", true) {
		t.Fatal("wake must not lock")
	}
	if ShouldLockOnSleep("", true) {
		t.Fatal("empty event must not lock")
	}
	if ShouldLockOnSleep("com.apple.screenIsUnlocked", true) {
		t.Fatal("unlock notification must not lock")
	}
}
