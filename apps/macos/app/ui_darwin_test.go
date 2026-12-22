//go:build darwin && cgo

package main

import "testing"

// The rules for blocked navigation, links and web data are added to Wails'
// own window class by name. A Wails update that changes the class must fail
// here, not in the app.
func TestInstallGuards(t *testing.T) {
	if err := installGuards(); err != nil {
		t.Fatal(err)
	}
}
