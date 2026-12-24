//go:build fakes

// Package simtest runs github.com/dlebee/fido2-simulator for tests: from the
// checkout next to this repository, or from CV_FIDO2_SIMULATOR,
// which may also name a built program.
package simtest

import (
	"bufio"
	"encoding/json"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

var build struct {
	mu    sync.Mutex
	exe   string
	users int
}

func source() string {
	if v := os.Getenv("CV_FIDO2_SIMULATOR"); v != "" {
		return v
	}
	_, me, _, _ := runtime.Caller(0)
	return filepath.Join(filepath.Dir(me), "..", "..", "..", "..", "..", "fido2-simulator")
}

// Bench is a running simulator with its keys.
type Bench struct {
	Dir string
	t   testing.TB
}

// Start runs a bench of simulated keys that confirm by themselves. Key "a" is
// plugged in with PIN 1234, key "b" is not, with PIN 5678. The test is skipped
// when the simulator is not there.
func Start(t testing.TB) *Bench {
	t.Helper()
	src := source()
	built := strings.HasSuffix(src, ".exe") // on a PC without Go
	if _, err := os.Stat(filepath.Join(src, "go.mod")); err != nil && !built {
		t.Skipf("fido2-simulator is not at %s (set CV_FIDO2_SIMULATOR)", src)
	}
	build.mu.Lock()
	defer build.mu.Unlock()
	if built {
		build.exe = src
	} else if build.users == 0 {
		dir, err := os.MkdirTemp("", "cv-sim")
		if err != nil {
			t.Fatal(err)
		}
		build.exe = filepath.Join(dir, "fido2-simulator.exe")
		c := exec.Command("go", "build", "-o", build.exe, "./cmd/fido2-simulator")
		c.Dir = src
		if out, err := c.CombinedOutput(); err != nil {
			_ = os.RemoveAll(dir)
			t.Fatalf("%v\n%s", err, out)
		}
	}
	build.users++
	t.Cleanup(func() { // after the simulator ended, below
		build.mu.Lock()
		defer build.mu.Unlock()
		if build.users--; build.users == 0 && !built {
			_ = os.RemoveAll(filepath.Dir(build.exe))
		}
	})
	dir, err := os.MkdirTemp("", "k") // short: socket paths have a limit
	if err != nil {
		t.Fatal(err)
	}
	c := exec.Command(build.exe, "-dir", dir, "-presence", "screen")
	c.Stderr = os.Stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Process.Kill()
		_ = c.Wait()
		_ = os.RemoveAll(dir)
	})
	b := &Bench{Dir: dir, t: t}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := b.do(map[string]any{"action": "state"}); err == nil {
			b.Auto("a", true)
			b.Auto("b", true)
			return b
		} else if time.Now().After(end) {
			t.Fatalf("the simulator did not start: %v", err)
		}
	}
}

func (b *Bench) do(cmd map[string]any) (map[string]any, error) {
	c, err := net.DialTimeout("unix", filepath.Join(b.Dir, "control.ctl"), time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := json.NewEncoder(c).Encode(cmd); err != nil {
		return nil, err
	}
	var out map[string]any
	if err := json.NewDecoder(bufio.NewReader(c)).Decode(&out); err != nil {
		return nil, err
	}
	if out["ok"] != true {
		return nil, errors.New("simulator: " + out["error"].(string))
	}
	return out, nil
}

// Do sends one control command (docs/CONTROL.md in the simulator).
func (b *Bench) Do(cmd map[string]any) map[string]any {
	b.t.Helper()
	out, err := b.do(cmd)
	if err != nil {
		b.t.Fatal(err)
	}
	return out
}

// Plug plugs key id in or out.
func (b *Bench) Plug(id string, in bool) {
	b.t.Helper()
	b.Do(map[string]any{"action": "plug", "id": id, "on": in})
}

// Auto sets whether key id confirms by itself or waits for Answer.
func (b *Bench) Auto(id string, on bool) {
	b.t.Helper()
	b.Do(map[string]any{"action": "auto", "id": id, "on": on})
}

// Answer waits until key id asks, then touches it or declines.
func (b *Bench) Answer(id string, yes bool) error {
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(20 * time.Millisecond) {
		if _, err := b.do(map[string]any{"action": "approve", "id": id, "on": yes}); err == nil {
			return nil
		} else if time.Now().After(end) {
			return err
		}
	}
}
