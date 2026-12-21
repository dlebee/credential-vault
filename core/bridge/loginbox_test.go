package bridge_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
)

// fakeBox records opens; Close calls the closed callback like the real box.
type fakeBox struct {
	mu       sync.Mutex
	avail    bool
	opened   []loginbox.Request
	closed   func()
	closes   int
	openFail error
}

func (f *fakeBox) Available() bool { f.mu.Lock(); defer f.mu.Unlock(); return f.avail }
func (f *fakeBox) Open(req loginbox.Request, closed func()) error {
	f.mu.Lock()
	if f.openFail != nil {
		f.mu.Unlock()
		return f.openFail
	}
	prev := f.closed
	f.opened = append(f.opened, req)
	f.closed = closed
	f.mu.Unlock()
	if prev != nil {
		prev()
	}
	return nil
}
func (f *fakeBox) OpenToken(loginbox.TokenRequest, func([]byte) error, func()) error {
	return errors.New("not in this test")
}
func (f *fakeBox) Close() {
	f.mu.Lock()
	c := f.closed
	f.closed = nil
	if c != nil {
		f.closes++
	}
	f.mu.Unlock()
	if c != nil {
		c()
	}
}
func (f *fakeBox) count() (int, int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.opened), f.closes
}

// viewCore serves a settable plugin view.
type viewCore struct {
	*stubCore
	mu   sync.Mutex
	view string
}

func (v *viewCore) setView(s string) { v.mu.Lock(); v.view = s; v.mu.Unlock() }
func (v *viewCore) PluginView(context.Context, string, string) (json.RawMessage, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return json.RawMessage(v.view), nil
}

const codeView = `{"stack":[{"deviceCode":{"url":"https://github.com/login/device","code":"ABCD-1234"}},{"button":{"id":"cancel","label":"Cancel"}}]}`

func startBoxBridge(t *testing.T, box loginbox.Box) (*viewCore, *bridge.Memory) {
	t.Helper()
	core := &viewCore{stubCore: newStub(), view: codeView}
	b, err := bridge.New(bridge.Config{Core: core, ActivityEvery: -1, LoginBox: box})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	return core, mem
}

const openArgs = `{"vault":"work","plugin":"github-cli","url":"https://github.com/login/device","code":"ABCD-1234","title":"GitHub sign-in"}`

func TestLoginBoxUnavailable(t *testing.T) {
	_, mem := startBoxBridge(t, nil)
	r := call(t, mem, "1", "loginbox.state", "")
	if r["result"].(map[string]any)["available"] != false {
		t.Fatalf("state = %v", r)
	}
	r = call(t, mem, "2", "loginbox.open", openArgs)
	if !strings.Contains(fmt.Sprint(r["error"]), "not installed") {
		t.Fatalf("open = %v", r)
	}
}

func TestLoginBoxOpenValidates(t *testing.T) {
	box := &fakeBox{avail: true}
	_, mem := startBoxBridge(t, box)
	for i, args := range []string{
		`{"vault":"work","plugin":"github-cli","url":"http://example.com/","code":"A"}`,
		`{"vault":"work","plugin":"github-cli","url":"https://example.com/ x","code":"A"}`,
		`{"vault":"work","plugin":"github-cli","url":"https://example.com/","code":"A B"}`,
		`{"vault":"../x","plugin":"github-cli","url":"https://example.com/","code":"A"}`,
		`{"vault":"work","plugin":"github-cli","url":"https://example.com/","extra":1}`,
	} {
		r := call(t, mem, "v"+string(rune('a'+i)), "loginbox.open", args)
		if r["error"] == nil {
			t.Errorf("%s accepted", args)
		}
	}
	if n, _ := box.count(); n != 0 {
		t.Fatalf("%d boxes opened", n)
	}
}

func waitBoxEvent(t *testing.T, mem *bridge.Memory, open bool, after int) int {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		sent := mem.Sent()
		for i := after; i < len(sent); i++ {
			var msg struct {
				Event string         `json:"event"`
				Data  map[string]any `json:"data"`
			}
			if json.Unmarshal(sent[i], &msg) == nil && msg.Event == "loginbox.changed" && msg.Data["open"] == open {
				return i + 1
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("no loginbox.changed open=%v", open)
	return 0
}

func TestLoginBoxOpenAndClose(t *testing.T) {
	box := &fakeBox{avail: true}
	_, mem := startBoxBridge(t, box)
	r := call(t, mem, "1", "loginbox.open", openArgs)
	res, _ := r["result"].(map[string]any)
	if res == nil || res["open"] != true || res["vault"] != "work" || res["plugin"] != "github-cli" {
		t.Fatalf("open = %v", r)
	}
	if box.opened[0].URL != "https://github.com/login/device" || box.opened[0].Code != "ABCD-1234" || box.opened[0].Title != "GitHub sign-in" {
		t.Fatalf("request = %+v", box.opened[0])
	}
	at := waitBoxEvent(t, mem, true, 0)
	call(t, mem, "2", "loginbox.close", "")
	waitBoxEvent(t, mem, false, at)
	r = call(t, mem, "3", "loginbox.state", "")
	if r["result"].(map[string]any)["open"] != false {
		t.Fatalf("state after close = %v", r)
	}
}

func TestLoginBoxClosesWhenCodeGoes(t *testing.T) {
	box := &fakeBox{avail: true}
	core, mem := startBoxBridge(t, box)
	call(t, mem, "1", "loginbox.open", openArgs)
	at := waitBoxEvent(t, mem, true, 0)

	// A view update that still shows the code keeps the box; one for
	// another plugin is ignored.
	core.events <- engine.Event{Kind: engine.EventView, Vault: "work", Plugin: "github-cli", Time: time.Now()}
	core.events <- engine.Event{Kind: engine.EventView, Vault: "work", Plugin: "azure-cli", Time: time.Now()}
	time.Sleep(100 * time.Millisecond)
	if _, c := box.count(); c != 0 {
		t.Fatal("closed while the code is still shown")
	}

	core.setView(`{"status":{"level":"ready","text":"Signed in"}}`)
	core.events <- engine.Event{Kind: engine.EventView, Vault: "work", Plugin: "github-cli", Time: time.Now()}
	waitBoxEvent(t, mem, false, at)
}

func TestLoginBoxClosesWhenVaultLocks(t *testing.T) {
	box := &fakeBox{avail: true}
	core, mem := startBoxBridge(t, box)
	call(t, mem, "1", "loginbox.open", openArgs)
	at := waitBoxEvent(t, mem, true, 0)
	core.events <- engineEvent("vault", "other", "locked")
	time.Sleep(50 * time.Millisecond)
	if _, c := box.count(); c != 0 {
		t.Fatal("another vault's lock closed the box")
	}
	core.events <- engineEvent("vault", "work", "locked")
	waitBoxEvent(t, mem, false, at)
}

// A second open replaces the first; the first box's late close does not
// mark the new one closed.
func TestLoginBoxSecondOpenReplaces(t *testing.T) {
	box := &fakeBox{avail: true}
	_, mem := startBoxBridge(t, box)
	call(t, mem, "1", "loginbox.open", openArgs)
	call(t, mem, "2", "loginbox.open", strings.Replace(openArgs, "ABCD-1234", "WXYZ-9876", 1))
	r := call(t, mem, "3", "loginbox.state", "")
	if r["result"].(map[string]any)["open"] != true {
		t.Fatalf("state = %v", r)
	}
}
