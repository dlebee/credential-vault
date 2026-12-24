package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// An MCP client starts the helper without CV_ROOT: the token file's
// folder says which app made the pairing.
func TestMCPSockFromTokenFile(t *testing.T) {
	t.Setenv("CV_HOME", "")
	t.Setenv("CV_ROOT", "")
	root, err := os.MkdirTemp("", "cvr")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(root)
	for _, d := range []string{"run", "mcp"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	file := filepath.Join(root, "mcp", "claude-code.token")
	// No app socket yet: fall back to ~/.cv.
	got, err := mcpSockPath(file)
	if err != nil || got == filepath.Join(root, "run", "app.sock") {
		t.Fatalf("without a socket: %q %v", got, err)
	}
	ln, err := net.Listen("unix", filepath.Join(root, "run", "app.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if got, _ := mcpSockPath(file); got != filepath.Join(root, "run", "app.sock") {
		t.Fatalf("socket %q", got)
	}
	t.Setenv("CV_ROOT", "/elsewhere")
	if got, _ := mcpSockPath(file); got != filepath.Join("/elsewhere", "run", "app.sock") {
		t.Fatalf("CV_ROOT ignored: %q", got)
	}
}
