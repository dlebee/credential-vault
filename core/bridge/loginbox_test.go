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

	"github.com/dlebee/credential-vault/core/boximage"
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

// fakeImage "downloads" in steps; installing makes the box available.
type fakeImage struct {
	box   *fakeBox
	fail  error
	gate  chan struct{}
	calls int
	mu    sync.Mutex
}

func (f *fakeImage) Installed() bool { return f.box.Available() }
func (f *fakeImage) Fetch(ctx context.Context, progress func(boximage.Progress)) error {
	f.mu.Lock()
	f.calls++
	fail := f.fail
	f.mu.Unlock()
	progress(boximage.Progress{Done: 0, Total: 1000})
	<-f.gate
	progress(boximage.Progress{Done: 500, Total: 1000})
	if fail != nil {
		return fail
	}
	progress(boximage.Progress{Done: 1000, Total: 1000})
	f.box.mu.Lock()
	f.box.avail = true
	f.box.mu.Unlock()
	return nil
}

func waitView(t *testing.T, mem *bridge.Memory, ok func(map[string]any) bool) map[string]any {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sent := mem.Sent()
		for i := len(sent) - 1; i >= 0; i-- {
			var msg map[string]any
			if json.Unmarshal(sent[i], &msg) == nil && msg["event"] == "loginbox.changed" {
				if d, _ := msg["data"].(map[string]any); d != nil && ok(d) {
					return d
				}
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no matching loginbox.changed")
	return nil
}

// The image is fetched on first use: progress is pushed, then the box is
// available. A failed download says so plainly and can be started again.
func TestLoginBoxGetsItsImage(t *testing.T) {
	box := &fakeBox{}
	img := &fakeImage{box: box, gate: make(chan struct{}), fail: errors.New("boximage: release loginbox/v0.1.0: connection reset")}
	core := &viewCore{stubCore: newStub(), view: codeView}
	b, err := bridge.New(bridge.Config{Core: core, ActivityEvery: -1, LoginBox: box, BoxImage: img})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	st := call(t, mem, "1", "loginbox.state", "")["result"].(map[string]any)
	if st["available"] != false || st["canGet"] != true {
		t.Fatalf("state %v", st)
	}
	r := call(t, mem, "2", "loginbox.get", "")
	if r["ok"] != true || r["result"].(map[string]any)["getting"] != true {
		t.Fatalf("get %v", r)
	}
	// A second get while one runs starts nothing new.
	call(t, mem, "3", "loginbox.get", "")
	img.gate <- struct{}{}
	d := waitView(t, mem, func(d map[string]any) bool { return d["getting"] != true && d["getError"] != nil })
	if !strings.Contains(d["getError"].(string), "try again") || d["available"] != false {
		t.Fatalf("after a failure %v", d)
	}
	if img.calls != 1 {
		t.Fatalf("fetches %d", img.calls)
	}
	// Retry, and it works.
	img.mu.Lock()
	img.fail = nil
	img.mu.Unlock()
	call(t, mem, "4", "loginbox.get", "")
	waitView(t, mem, func(d map[string]any) bool { return d["getting"] == true && d["total"] == float64(1000) })
	img.gate <- struct{}{}
	d = waitView(t, mem, func(d map[string]any) bool { return d["getting"] != true })
	if d["available"] != true || d["getError"] != nil || d["done"] != float64(1000) {
		t.Fatalf("after the download %v", d)
	}
}

// Without an image source (a dev build), get says so; nothing starts.
func TestLoginBoxGetWithoutASource(t *testing.T) {
	_, mem := startBoxBridge(t, &fakeBox{})
	if st := call(t, mem, "1", "loginbox.state", "")["result"].(map[string]any); st["canGet"] != false {
		t.Fatalf("state %v", st)
	}
	if r := call(t, mem, "2", "loginbox.get", ""); r["ok"] != false {
		t.Fatalf("get %v", r)
	}
}

// The engine's way in: GetLoginBox joins a running download and returns when
// it ends.
func TestGetLoginBoxWaitsForTheImage(t *testing.T) {
	box := &fakeBox{}
	img := &fakeImage{box: box, gate: make(chan struct{})}
	b, err := bridge.New(bridge.Config{Core: newStub(), ActivityEvery: -1, LoginBox: box, BoxImage: img})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.Close() })
	mem := bridge.NewMemory()
	t.Cleanup(mem.Close)
	if err := b.Attach(mem); err != nil {
		t.Fatal(err)
	}
	call(t, mem, "1", "loginbox.get", "")
	got := make(chan error, 1)
	go func() { got <- b.GetLoginBox(context.Background()) }()
	img.gate <- struct{}{}
	if err := <-got; err != nil || !box.Available() || img.calls != 1 {
		t.Fatalf("%v, %d fetches", err, img.calls)
	}
	if err := b.GetLoginBox(context.Background()); err != nil || img.calls != 1 {
		t.Fatalf("installed: %v, %d fetches", err, img.calls)
	}
}
