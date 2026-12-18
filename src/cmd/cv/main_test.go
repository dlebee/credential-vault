package main

import (
	"os"
	"testing"
)

// TestMain gives the whole test binary a throwaway CV_HOME. Tests set their
// own with t.Setenv, which restores the previous value when they end, while
// engines they started may still be running (their goroutines outlive the
// test). Without this, the value restored would be "unset", and a late
// engine goroutine would use the real ~/.cv: on 2026-12-18 one replaced the
// running app's ~/.cv/run/engine.sock.
func TestMain(m *testing.M) {
	home, err := os.MkdirTemp("", "cv-test-home-")
	if err != nil {
		panic(err)
	}
	os.Setenv("CV_HOME", home)
	// Never touch the user's git config: the engine writes include lines.
	os.Setenv("GIT_CONFIG_GLOBAL", home+"/gitconfig")
	os.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	code := m.Run()
	os.RemoveAll(home)
	os.Exit(code)
}
