//go:build !fakes

package engine

import "testing"

// A release build can never skip the recovery code.
func TestReleaseHasNoRecoverySkip(t *testing.T) {
	if testBuild {
		t.Fatal("a release build reports itself as a test build")
	}
	var e any = &Engine{}
	if _, ok := e.(interface{ SetupRecoverySkip(any) error }); ok {
		t.Fatal("release engine has SetupRecoverySkip")
	}
}
