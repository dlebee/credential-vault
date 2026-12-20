//go:build !fakes

package main

// extraDoctl is empty in a normal build. Tests that point at a stand-in
// compile the daemon with -tags fakes.
func extraDoctl(func(string) string) string { return "" }
