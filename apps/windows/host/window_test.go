//go:build windows && vmtest && fakes

package host_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/dlebee/credential-vault/apps/windows/whp"
)

// tab is one of the app's pages, seen through WebView2's debugging port.
type tab struct {
	t  *testing.T
	c  *websocket.Conn
	id int
}

func (b *tab) call(method string, params any) json.RawMessage {
	b.t.Helper()
	b.id++
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	raw, _ := json.Marshal(map[string]any{"id": b.id, "method": method, "params": params})
	if err := b.c.Write(ctx, websocket.MessageText, raw); err != nil {
		b.t.Fatal(err)
	}
	for {
		_, m, err := b.c.Read(ctx)
		if err != nil {
			b.t.Fatalf("%s: %v", method, err)
		}
		var r struct {
			ID     int             `json:"id"`
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(m, &r) == nil && r.ID == b.id {
			if r.Error != nil {
				b.t.Fatalf("%s: %s", method, r.Error)
			}
			return r.Result
		}
	}
}

func (b *tab) eval(js string) string {
	b.t.Helper()
	var r struct {
		Result struct {
			Value any `json:"value"`
		} `json:"result"`
		Exception json.RawMessage `json:"exceptionDetails"`
	}
	raw := b.call("Runtime.evaluate", map[string]any{"expression": js, "returnByValue": true, "awaitPromise": true})
	if err := json.Unmarshal(raw, &r); err != nil || r.Exception != nil {
		b.t.Fatalf("%s: %s", js, raw)
	}
	return fmt.Sprint(r.Result.Value)
}

func (b *tab) text() string { return b.eval("document.body ? document.body.innerText : ''") }

func (b *tab) wait(what string) {
	b.t.Helper()
	for end := time.Now().Add(8 * time.Second); !strings.Contains(b.text(), what); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			b.picture("failed")
			b.t.Fatalf("the page never said %q:\n%s", what, b.text())
		}
	}
}

// click presses the enabled button or link whose words start with label, as a
// person would once it is there.
func (b *tab) click(label string) {
	b.t.Helper()
	q, _ := json.Marshal(label)
	js := `(() => { const e = [...document.querySelectorAll("button, a, [role=button], [role=radio], label")].find((e) =>
		!e.disabled && e.getAttribute("aria-disabled") !== "true" && e.offsetParent && (e.innerText || e.getAttribute("aria-label") || "").trim().startsWith(` + string(q) + `));
		if (e) e.click(); return !!e; })()`
	for end := time.Now().Add(20 * time.Second); b.eval(js) != "true"; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			b.picture("failed")
			b.t.Fatalf("no button %q:\n%s", label, b.text())
		}
	}
}

// picture saves the page when CV_WINDOW_PICTURES names a folder.
func (b *tab) picture(name string) {
	dir := os.Getenv("CV_WINDOW_PICTURES")
	if dir == "" {
		return
	}
	var r struct {
		Data string `json:"data"`
	}
	_ = json.Unmarshal(b.call("Page.captureScreenshot", map[string]any{"format": "png"}), &r)
	if raw, err := base64.StdEncoding.DecodeString(r.Data); err == nil {
		_ = os.WriteFile(filepath.Join(dir, name+".png"), raw, 0o600)
	}
}

func openTab(t *testing.T, port int, end string, gone <-chan struct{}) *tab {
	t.Helper()
	for stop := time.Now().Add(30 * time.Second); time.Now().Before(stop); time.Sleep(200 * time.Millisecond) {
		select {
		case <-gone:
			t.Fatal("the window program ended")
		default:
		}
		r, err := http.Get(fmt.Sprintf("http://127.0.0.1:%d/json", port))
		if err != nil {
			continue
		}
		var tabs []struct {
			URL string `json:"url"`
			WS  string `json:"webSocketDebuggerUrl"`
		}
		err = json.NewDecoder(r.Body).Decode(&tabs)
		_ = r.Body.Close()
		if err != nil {
			continue
		}
		for _, x := range tabs {
			if strings.HasSuffix(x.URL, end) || end == "/" && !strings.Contains(x.URL, "buddy") && strings.HasPrefix(x.URL, "http://wails.localhost/") {
				c, _, err := websocket.Dial(context.Background(), x.WS, nil)
				if err != nil {
					t.Fatal(err)
				}
				c.SetReadLimit(64 << 20)
				t.Cleanup(func() { _ = c.CloseNow() })
				return &tab{t: t, c: c}
			}
		}
	}
	t.Fatalf("no page %s", end)
	return nil
}

// window builds and starts the real window program against w.
func (w *world) window(exe, hello string) (main, buddy *tab, cmd *exec.Cmd) {
	t := w.t
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	if hello != "" {
		hello = filepath.Join(w.sim.Dir, hello+".sock")
	}
	dir := t.TempDir()
	ui, _ := filepath.Abs("../../../ui/dist")
	if err := os.CopyFS(filepath.Join(dir, "ui"), os.DirFS(ui)); err != nil {
		t.Skipf("no page: cd ui && npm ci && npm run build (%v)", err)
	}
	profile, err := os.MkdirTemp("", "cvw") // Edge's helpers let go of it late
	if err != nil {
		t.Fatal(err)
	}
	cfg, _ := json.Marshal(map[string]any{"pipe": w.pipe, "dir": dir, "profile": profile, "sim": w.sim.Dir, "hello": hello, "port": port,
		"secret": "a-token", "pins": map[string]string{"Security key": "1234", "Security key 2": "5678"}})
	file := filepath.Join(dir, "dev.json")
	if err := os.WriteFile(file, cfg, 0o600); err != nil {
		t.Fatal(err)
	}
	c := exec.Command(exe)
	c.Env = append(os.Environ(), "CV_DEV_WINDOW="+file)
	c.Stdout, c.Stderr = os.Stderr, os.Stderr
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = c.Process.Kill()
		for range 30 {
			if os.RemoveAll(profile) == nil {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
	})
	gone := make(chan struct{})
	go func() { _, _ = c.Process.Wait(); close(gone) }()
	return openTab(t, port, "/", gone), openTab(t, port, "#/buddy", gone), c
}

// fill types into the field with this label or placeholder.
func (b *tab) fill(placeholder, value string) {
	b.t.Helper()
	p, _ := json.Marshal("input[placeholder=\"" + placeholder + "\"]")
	v, _ := json.Marshal(value)
	if b.eval(`(() => { const e = document.querySelector(`+string(p)+`); if (!e) return false;
		Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(e, `+string(v)+`);
		e.dispatchEvent(new Event("input", { bubbles: true })); return true; })()`) != "true" {
		b.t.Fatalf("no field %q:\n%s", placeholder, b.text())
	}
}

// TestWindow goes through the real window's own pages, once with a security
// key and once with Windows Hello: first run, a vault, unlock and lock.
func TestWindow(t *testing.T) {
	if err := whp.Available(); err != nil {
		t.Skip(err)
	}
	// A production build boots only the images it was linked with.
	var pins []string
	for _, name := range []string{"vmlinuz", "vmlinux", "initramfs.cpio"} {
		b, err := os.ReadFile(filepath.Join(images(t), name))
		if err != nil {
			t.Fatal(err)
		}
		pins = append(pins, fmt.Sprintf("%s:%x", name, sha256.Sum256(b)))
	}
	exe := filepath.Join(t.TempDir(), "window.exe")
	if out, err := exec.Command("go", "build", "-tags", "fakes production", "-ldflags", "-X github.com/dlebee/credential-vault/apps/bootsum.pinned="+strings.Join(pins, ","), "-o", exe, "../cmd/credential-vault").CombinedOutput(); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	t.Run("key", func(t *testing.T) { t.Parallel(); throughTheWindow(t, exe, "") })
	t.Run("hello", func(t *testing.T) { t.Parallel(); throughTheWindow(t, exe, "a") })
}

func throughTheWindow(t *testing.T, exe, hello string) {
	w := newWorldFor(t, exe)
	main, buddy, _ := w.window(exe, hello)
	pic := func(name string) {
		if hello != "" {
			name = "hello-" + name
		}
		main.picture(name)
	}
	main.wait("Get started")
	pic("1-first")
	main.click("Get started")
	main.wait("Choose how to unlock")
	if x := main.text(); strings.Contains(x, "Mac") || strings.Contains(x, "Touch ID") {
		t.Fatalf("the page speaks of a Mac:\n%s", x)
	}
	pic("2-choose")
	if hello != "" {
		main.click("Use Windows Hello")
	} else {
		main.click("Use security key")
		main.click("Start")
		main.wait("Security key added")
		pic("3-key")
		main.click("Not now")
	}
	main.wait("You're set up")
	main.click("Open Vaults")
	main.click("+ New vault")
	main.fill("Work vault", "Work")
	pic("4-new")
	main.click("Create with")
	main.wait("Work is locked")
	pic("5-made")
	main.click("Unlock with")
	main.wait("1 of 1 vaults open")
	main.wait("Lock")
	pic("6-open")
	main.wait("No plugins in this vault yet")
	if x := main.eval(`getComputedStyle(document.querySelector("main")).scrollbarWidth`); x != "thin" {
		t.Errorf("the scroll bars are %s", x)
	}
	if x := main.text(); strings.Contains(x, "Mac") || strings.Contains(x, "Touch ID") {
		t.Errorf("the page speaks of a Mac:\n%s", x)
	}
	buddy.wait("Work")
	// At the top right of the desktop, until it is dragged.
	fromTopRight := func(want string) {
		t.Helper()
		x := ""
		for end := time.Now().Add(5 * time.Second); x != want && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			x = buddy.eval(`String(Math.round(screen.availLeft+screen.availWidth-screenX-innerWidth))+" "+String(Math.round(screenY-screen.availTop))`)
		}
		if x != want {
			t.Errorf("the buddy is %s from the top right, not %s", x, want)
		}
	}
	fromTopRight("12 12")
	buddy.eval(`chrome.webview.postMessage("test:1:moveBuddy:-100:50"); ""`)
	fromTopRight("112 62")
	buddy.picture("buddy" + hello)
	// The slim buddy: at once, its window as narrow as the pill, its right
	// edge where it was, and nothing cut off.
	vault := main.eval("location.hash")
	size := func(to, want string) {
		t.Helper()
		main.eval("location.hash = '#/DSetBuddy'")
		main.wait("Which vaults")
		main.eval(`(() => { const e = document.querySelector("#buddy-size"); e.value = "` + to + `"; e.dispatchEvent(new Event("change", { bubbles: true })); return ""; })()`)
		x := ""
		for end := time.Now().Add(5 * time.Second); x != want && time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			x = buddy.eval(`String(innerWidth)`)
		}
		if x != want {
			t.Errorf("the %s buddy's window is %s wide, not %s", to, x, want)
		}
		fromTopRight("112 62")
		if x := buddy.eval(`[...document.querySelectorAll(".buddy.bud, .buddy.bud *")].filter((e) => { const r = e.getBoundingClientRect();
			return !e.closest(".sr-only") && !e.closest("svg") && r.width && (r.left < -1 || r.right > innerWidth + 1 || r.bottom > innerHeight + 1); }).map((e) => e.tagName + "." + (e.getAttribute("class") || "")).join(" ")`); x != "" {
			t.Errorf("the %s buddy's window cuts off %s", to, x)
		}
		pic("buddy-settings-" + to)
		buddy.picture("buddy" + hello + "-" + to)
	}
	size("slim", "48")
	size("normal", "68")
	main.eval("location.hash = " + fmt.Sprintf("%q", vault))
	main.click("Lock")
	main.wait("0 of 1 vaults open")
	for end := time.Now().Add(5 * time.Second); strings.Contains(main.text(), "Waiting for"); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			pic("waiting")
			t.Fatal("the page still waits for a person")
		}
	}
	for _, page := range []string{"DSettings", "DCatalog", "DVaults"} { // the pages people read
		main.eval("location.hash = '#/" + page + "'")
		time.Sleep(300 * time.Millisecond)
		pic(page)
		if x := main.text(); strings.Contains(x, " Mac") || strings.Contains(x, "Touch ID") || strings.Contains(x, "macOS") {
			t.Errorf("%s speaks of a Mac:\n%s", page, x)
		}
	}
}
