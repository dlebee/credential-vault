//go:build !fakes

package main

// writeTestSecret is a no-op in a normal build. Tests that need the
// received bytes compile hellod with -tags fakes.
func writeTestSecret([]byte) {}
