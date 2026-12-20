//go:build !fakes

package main

// standinEnv is empty in a normal build. Tests that need the stand-in
// variables compile the daemon with -tags fakes.
func standinEnv(func(string) string) []string { return nil }
