package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/runner"
)

func shortDir(t *testing.T) string {
	d, err := os.MkdirTemp("/tmp", "cvs") // unix socket paths are limited to 104 bytes
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

// A second engine never takes the socket of one that answers; a stale
// socket file nobody answers on is replaced.
func TestShellSocketIsNotStolen(t *testing.T) {
	path := filepath.Join(shortDir(t), "run", "engine.sock")
	first, ino, err := listenShellSocket(path, true)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			c, err := first.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	if _, _, err := listenShellSocket(path, true); err != errSocketInUse {
		t.Fatalf("second engine: %v", err)
	}
	if inodeOf(path) != ino {
		t.Fatal("the live socket was replaced")
	}
	first.Close() // the first engine died; its socket file stays behind
	if _, err := os.Lstat(path); err != nil {
		t.Fatal("socket file gone on close (should stay until checked)")
	}
	second, ino2, err := listenShellSocket(path, true)
	if err != nil || ino2 == ino {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	second.Close()
}

// The serving engine notices its socket was removed or replaced and listens
// again; on stop it leaves a socket that isn't its own.
func TestServeShellsRelistens(t *testing.T) {
	home := shortDir(t)
	t.Setenv("CV_HOME", home)
	old := socketCheckEvery
	socketCheckEvery = 50 * time.Millisecond
	defer func() { socketCheckEvery = old }()
	e := &engine{log: audit.Log{Path: filepath.Join(home, "audit.log")}, vms: map[string]runner.Vault{}}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { e.serveShells(stop); close(done) }()
	path := socketPath()
	answers := func() bool {
		c, err := net.DialTimeout("unix", path, time.Second)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}
	waitFor := func(what string, f func() bool) {
		t.Helper()
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
			if f() {
				return
			}
		}
		t.Fatal(what)
	}
	waitFor("engine never listened", answers)
	os.Remove(path) // something deleted it
	waitFor("engine did not listen again after its socket was removed", answers)
	// Replaced by a dead socket file (another process that exited).
	os.Remove(path)
	l, _ := net.Listen("unix", path)
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	l.Close()
	ino := inodeOf(path)
	waitFor("engine did not take back a replaced socket", func() bool { return inodeOf(path) != ino && answers() })
	// Someone else's live socket at stop time is left alone.
	os.Remove(path)
	other, _ := net.Listen("unix", path)
	defer other.Close()
	otherIno := inodeOf(path)
	time.Sleep(200 * time.Millisecond) // the engine sees a live socket it doesn't own: it waits
	if inodeOf(path) != otherIno {
		t.Fatal("the engine took a live socket")
	}
	close(stop)
	<-done
	if inodeOf(path) != otherIno {
		t.Fatal("stop removed a socket that wasn't the engine's")
	}
	b, _ := os.ReadFile(filepath.Join(home, "audit.log"))
	if !strings.Contains(string(b), "listening again") || !strings.Contains(string(b), "another credential-vault engine") {
		t.Fatalf("audit: %s", b)
	}
}
