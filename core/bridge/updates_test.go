package bridge_test

import (
	"errors"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/installer"
)

type stepClock struct{ now time.Time }

func (c *stepClock) Now() time.Time { return c.now }

func TestCheckUpdate(t *testing.T) {
	const args = `{"vault":"prod","plugin":"git"}`
	for _, c := range []struct {
		name, installed, newest, setting string
		folder, want                     bool
		reads                            int
	}{
		{name: "newer release", installed: "0.1.0", newest: "0.1.2", setting: "daily", want: true, reads: 1},
		{name: "newest installed", installed: "0.1.2", newest: "0.1.2", setting: "daily", reads: 1},
		{name: "ahead of the newest", installed: "0.10.0", newest: "0.9.0", setting: "weekly", reads: 1},
		{name: "never looks", installed: "0.1.2", newest: "0.1.2", setting: "never", want: true},
		{name: "from a folder", installed: "0.1.2", setting: "daily", folder: true, want: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			stub := newStub()
			stub.newest = c.newest
			stub.installed = []installer.Record{{ID: "git", Version: c.installed, Repository: "github.com/acme/git", Developer: c.folder}}
			_, mem := startBridge(t, stub)
			if got := call(t, mem, "s", "settings.catalog", `{"checkUpdates":"`+c.setting+`","installUpdates":"ask","developerFolder":false}`); got["ok"] != true {
				t.Fatalf("settings: %v", got)
			}
			for _, id := range []string{"a", "b"} {
				got := call(t, mem, id, "plugin.checkUpdate", args)
				if got["ok"] != true || got["result"].(map[string]any)["update"] != c.want {
					t.Fatalf("check: %v", got)
				}
			}
			stub.mu.Lock()
			defer stub.mu.Unlock()
			if stub.newestReads != c.reads {
				t.Fatalf("read the releases %d times, want %d", stub.newestReads, c.reads)
			}
		})
	}
}

// The releases are read again a day later, and after a failure at once.
func TestCheckUpdateReadsAgain(t *testing.T) {
	stub := newStub()
	stub.newestErr = errors.New("offline")
	stub.installed = []installer.Record{{ID: "git", Version: "0.1.0", Repository: "github.com/acme/git"}}
	clock := &stepClock{now: time.Date(2026, 12, 22, 9, 0, 0, 0, time.UTC)}
	b, err := bridge.New(bridge.Config{Core: stub, ActivityEvery: -1, Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	check := func(id string, ok, update bool) {
		t.Helper()
		got := call(t, mem, id, "plugin.checkUpdate", `{"vault":"prod","plugin":"git"}`)
		if got["ok"] != ok || (ok && got["result"].(map[string]any)["update"] != update) {
			t.Fatalf("%s: %v", id, got)
		}
	}
	check("offline", false, false)
	stub.mu.Lock()
	stub.newestErr, stub.newest = nil, "0.1.0"
	stub.mu.Unlock()
	check("current", true, false)
	stub.mu.Lock()
	stub.newest = "0.2.0"
	stub.mu.Unlock()
	check("sameday", true, false)
	got := call(t, mem, "now", "plugin.checkUpdate", `{"vault":"prod","plugin":"git","now":true}`)
	if got["ok"] != true || got["result"].(map[string]any)["update"] != true {
		t.Fatalf("asked now: %v", got)
	}
	check("remembered", true, true)
	stub.mu.Lock()
	stub.newest = "0.1.0"
	stub.mu.Unlock()
	check("still", true, true)
	stub.mu.Lock()
	stub.newest = "0.3.0"
	stub.mu.Unlock()
	clock.now = clock.now.Add(24 * time.Hour)
	check("nextday", true, true)
}

// A second update of a plugin is refused while the first one runs.
func TestSecondUpdateRefused(t *testing.T) {
	stub := newStub()
	stub.updateHold, stub.updateStarted = make(chan struct{}), make(chan struct{}, 4)
	_, mem := startBridge(t, stub)
	const args = `{"vault":"prod","plugin":"git"}`
	mem.Inject([]byte(`{"id":"first","cmd":"plugin.update","args":` + args + `}`))
	<-stub.updateStarted
	if got := call(t, mem, "second", "plugin.update", args); got["ok"] != false {
		t.Fatalf("second update ran: %v", got)
	}
	close(stub.updateHold)
	if got := call(t, mem, "other", "plugin.update", `{"vault":"prod","plugin":"linode"}`); got["ok"] != true {
		t.Fatalf("another plugin: %v", got)
	}
	for i := 0; ; i++ {
		got := call(t, mem, "again"+string(rune('a'+i)), "plugin.update", args)
		if got["ok"] == true {
			return
		}
		if i > 20 {
			t.Fatalf("still refused after the first ended: %v", got)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
