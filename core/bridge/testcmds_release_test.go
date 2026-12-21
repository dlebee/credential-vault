//go:build !fakes

package bridge

import "testing"

// A release build has no test-only commands: setup.skipRecovery is unknown.
func TestReleaseHasNoTestCommands(t *testing.T) {
	if len(testCommands) != 0 {
		t.Fatalf("release bridge has test commands: %v", testCommands)
	}
}
