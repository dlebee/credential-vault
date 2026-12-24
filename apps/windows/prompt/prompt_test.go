//go:build windows

package prompt

import (
	"context"
	"errors"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// ownDesktop runs the tests again on a desktop of their own, so their windows
// never take the keyboard from whoever is using this PC.
func ownDesktop() {
	const mark = "CV_PROMPT_DESKTOP"
	if os.Getenv(mark) != "" {
		return
	}
	check := func(err error) {
		if err != nil {
			panic(err)
		}
	}
	name := "cv-prompt-" + strconv.Itoa(os.Getpid())
	const all = 0x01ff
	if h, _, err := user32.NewProc("CreateDesktopW").Call(ptr(w16(name)), 0, 0, 0, all, 0); h == 0 {
		panic(err)
	}
	check(os.Setenv(mark, name))
	exe, err := os.Executable()
	check(err)
	si := windows.StartupInfo{Desktop: w16(name), Flags: windows.STARTF_USESTDHANDLES}
	si.Cb = uint32(unsafe.Sizeof(si))
	for f, h := range map[*os.File]*windows.Handle{os.Stdin: &si.StdInput, os.Stdout: &si.StdOutput, os.Stderr: &si.StdErr} {
		*h = windows.Handle(f.Fd())
		_ = windows.SetHandleInformation(*h, windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT)
	}
	var pi windows.ProcessInformation
	line := windows.ComposeCommandLine(append([]string{exe}, os.Args[1:]...))
	check(windows.CreateProcess(w16(exe), w16(line), nil, nil, true, 0, nil, nil, &si, &pi))
	_, err = windows.WaitForSingleObject(pi.Process, windows.INFINITE)
	check(err)
	var code uint32
	check(windows.GetExitCodeProcess(pi.Process, &code))
	os.Exit(int(code))
}

// TestMain gives the windows today's look, as the app's manifest does
// (apps/windows/build). Without it Windows draws other controls, which take
// colours these do not.
func TestMain(m *testing.M) {
	ownDesktop()
	const look = `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
<dependency><dependentAssembly><assemblyIdentity type="win32" name="Microsoft.Windows.Common-Controls" version="6.0.0.0" processorArchitecture="*" publicKeyToken="6595b64144ccf1df" language="*"/></dependentAssembly></dependency>
</assembly>`
	f := filepath.Join(os.TempDir(), "cv-look-"+strconv.Itoa(os.Getpid())+".manifest")
	if err := os.WriteFile(f, []byte(look), 0o600); err != nil {
		panic(err)
	}
	c := struct {
		size, flags    uint32
		source         *uint16
		arch, lang     uint16
		dir, res, name *uint16
		module         uintptr
	}{source: w16(f)}
	c.size = uint32(unsafe.Sizeof(c))
	h, _, err := kernel.NewProc("CreateActCtxW").Call(uintptr(unsafe.Pointer(&c)))
	_ = os.Remove(f)
	if h == ^uintptr(0) {
		panic(err)
	}
	onThread = func() {
		var cookie uintptr
		if ok, _, err := kernel.NewProc("ActivateActCtx").Call(h, uintptr(unsafe.Pointer(&cookie))); ok == 0 {
			panic(err)
		}
		_, _, _ = windows.NewLazySystemDLL("comctl32.dll").NewProc("InitCommonControls").Call()
	}
	// On a desktop with no input service a field's first focus can wait 6 seconds for it.
	_, _, _ = windows.NewLazySystemDLL("imm32.dll").NewProc("ImmDisableIME").Call(^uintptr(0))
	os.Exit(m.Run())
}

const words = "legal winner thank year wave sausage worth useful legal winner thank yellow"

// person drives the next windows from another thread, off the screen.
func person(t *testing.T, act func(d *dialog)) {
	t.Helper()
	probe = func(d *dialog) {
		time.Sleep(100 * time.Millisecond) // painted by then, on a busy PC too
		snapshot(t, d)
		act(d)
	}
	t.Cleanup(func() { probe = nil })
}

func click(d *dialog, text string) {
	for _, c := range append(append([]*control{}, d.items...), d.buttons...) {
		if (c.kind == kButton || c.kind == kCheck) && strings.HasPrefix(c.text, text) {
			if on, _, _ := pIsEnabled.Call(c.hwnd); on != 0 { // as for a mouse
				_, _, _ = pSendMessage.Call(c.hwnd, bmClick, 0, 0)
			}
			return
		}
	}
	panic("no button " + text)
}

func typeIn(d *dialog, n int, s string) {
	for _, c := range d.items {
		if c.kind == kField || c.kind == kArea {
			if n--; n < 0 {
				_, _, _ = pSendMessage.Call(c.hwnd, 0x000C, 0, ptr(w16(s)))
				return
			}
		}
	}
}

func escape(d *dialog) { _, _, _ = pPostMessage.Call(d.hwnd, 0x0100, 0x1B, 0) }
func enter(d *dialog)  { _, _, _ = pPostMessage.Call(d.hwnd, 0x0100, 0x0D, 0) }

func ask(t *testing.T) (context.Context, *Windows) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	icon, err := os.ReadFile("../cmd/credential-vault/mcpb-icon.png")
	if err != nil {
		t.Fatal(err)
	}
	return ctx, &Windows{Icon: icon, Dark: func() bool { return strings.Contains(t.Name(), "Dark") }}
}

func TestDarkReason(t *testing.T) { TestReason(t) }

func TestReason(t *testing.T) {
	ctx, w := ask(t)
	r := port.ConfirmRequest{Reason: "Unlock prod for Claude Code: run kubectl get pods in the payments namespace.", Method: "Windows Hello"}
	seen := make(chan struct{}, 1)
	person(t, func(*dialog) { seen <- struct{}{} })
	during, done := w.ShowReason(ctx, r)
	select {
	case <-seen:
	case <-ctx.Done():
		t.Fatal("not shown")
	}
	if during.Err() != nil {
		t.Fatal("refused by itself")
	}
	done() // it goes away with the prompt it is about
	person(t, func(d *dialog) { _, _, _ = pPostMessage.Call(d.hwnd, wmClose, 0, 0) })
	during, done = w.ShowReason(ctx, r)
	select {
	case <-during.Done():
	case <-ctx.Done():
	}
	if ctx.Err() != nil {
		t.Fatal("closing it did not refuse")
	}
	done()
	person(t, func(*dialog) { t.Error("shown for a quick answer") })
	_, done = w.ShowReason(ctx, r)
	done()
}

// The reason never covers Windows' own prompt, and stays on its screen.
func TestBeside(t *testing.T) {
	work, own := rect{0, 0, 1920, 1032}, rect{0, 0, 476, 267}
	for _, theirs := range []rect{{732, 364, 1188, 668}, {732, 100, 1188, 404}, {200, 150, 656, 900}, {1300, 150, 1756, 900}, {0, 700, 456, 1004}} {
		x, y := besides(theirs, own, work)
		r := rect{x, y, x + own.R, y + own.B}
		if r.L < theirs.R && theirs.L < r.R && r.T < theirs.B && theirs.T < r.B || r.L < 0 || r.T < 0 || r.R > work.R || r.B > work.B {
			t.Errorf("%v: %v", theirs, r)
		}
	}
}

// Only a test build can skip the check of the recovery words.
func TestSkip(t *testing.T) {
	ctx, w := ask(t)
	has := false
	person(t, func(d *dialog) {
		has = slices.ContainsFunc(d.all(), func(c *control) bool { return strings.HasPrefix(c.text, "Skip") })
		if has {
			click(d, "Skip")
		} else {
			click(d, "Cancel")
		}
	})
	err := w.check(ctx, []byte(words), 3, 11)
	if has != TestBuild || TestBuild && err != nil || !TestBuild && !errors.Is(err, port.ErrCancelled) {
		t.Fatal(has, err)
	}
}

func TestSecret(t *testing.T) {
	ctx, w := ask(t)
	req := port.Request{Vault: "prod", Plugin: "Linode", Reason: "To list your servers. It goes straight into the vault.", Label: "API token"}
	person(t, func(d *dialog) {
		click(d, "Save") // empty: nothing happens
		typeIn(d, 0, "tökén 🔑")
		click(d, "Save")
	})
	got, err := w.AskSecret(ctx, req)
	if err != nil || string(got) != "tökén 🔑" {
		t.Fatalf("%q %v", got, err)
	}
	person(t, func(d *dialog) { typeIn(d, 0, "by enter"); enter(d) })
	if got, err := w.AskSecret(ctx, req); err != nil || string(got) != "by enter" {
		t.Fatalf("%q %v", got, err)
	}
	for _, away := range []func(*dialog){escape, func(d *dialog) { click(d, "Cancel") },
		func(d *dialog) { _, _, _ = pPostMessage.Call(d.hwnd, wmClose, 0, 0) }} {
		person(t, func(d *dialog) { typeIn(d, 0, "x"); away(d) })
		if got, err := w.AskSecret(ctx, req); got != nil || !errors.Is(err, port.ErrCancelled) {
			t.Fatal(got, err)
		}
	}
	short, cancel := context.WithTimeout(ctx, 200*time.Millisecond)
	defer cancel()
	person(t, func(*dialog) {})
	if _, err := w.AskSecret(short, req); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal(err)
	}
}

func TestDarkApproval(t *testing.T) {
	ctx, w := ask(t)
	r := port.ConfirmRequest{Vault: "prod", Reason: "Unlock prod for Claude Code: run kubectl get pods in the payments namespace.", Method: "security key"}
	person(t, func(d *dialog) { enter(d) }) // the keyboard starts on Cancel
	if err := w.ConfirmApproval(ctx, r); !errors.Is(err, port.ErrCancelled) {
		t.Fatal(err)
	}
	person(t, func(d *dialog) { click(d, "Continue") })
	if err := w.ConfirmApproval(ctx, r); err != nil {
		t.Fatal(err)
	}
	if err := w.ReviewHosts(ctx, port.HostReview{Vault: "prod", Plugin: "Kubernetes", Fingerprint: "a1b2-c3d4", Reason: "To call the cluster.",
		Hosts: []string{"api.example.com", "uploads.example.com", "registry.example.com", "a.example.com"}}); err != nil {
		t.Fatal(err)
	}
	person(t, func(d *dialog) { typeIn(d, 0, "1234"); click(d, "Continue") })
	if pin, err := w.AskPIN(ctx, port.PINRequest{Reason: "Use your security key", Retries: 1}); err != nil || string(pin) != "1234" {
		t.Fatal(err)
	}
}

func TestDarkSecret(t *testing.T)   { TestSecret(t) }
func TestApproval(t *testing.T)     { TestDarkApproval(t) }
func TestDarkRecovery(t *testing.T) { TestRecovery(t) }

func TestRecovery(t *testing.T) {
	ctx, w := ask(t)
	person(t, func(d *dialog) {
		click(d, "I've written") // not seen yet: it and Continue stay off
		click(d, "Continue")
		click(d, "Show")
		snapshot(t, d)
		click(d, "Continue")
		click(d, "I've written")
		snapshot(t, d)
		click(d, "Continue")
	})
	if err := w.ShowRecoveryCode(ctx, []byte(words)); err != nil {
		t.Fatal(err)
	}
	for typed, want := range map[string]error{"thank": nil, "year": port.ErrMismatch} {
		person(t, func(d *dialog) { typeIn(d, 0, " Thank "); typeIn(d, 1, typed); click(d, "Confirm") })
		if err := w.check(ctx, []byte(words), 3, 11); !errors.Is(err, want) || want == nil && err != nil {
			t.Fatal(typed, err)
		}
	}
	person(t, func(d *dialog) {
		typeIn(d, 0, "legal winner")
		click(d, "Recover")
		snapshot(t, d)
		typeIn(d, 0, "1. "+words)
		click(d, "Recover")
	})
	if got, err := w.AskRecoveryCode(ctx); err != nil || !strings.HasSuffix(string(got), "yellow") {
		t.Fatalf("%q %v", got, err)
	}
	person(t, func(d *dialog) { click(d, "Continue") })
	if err := w.ShowPairingCode(ctx, "Cursor", []byte("cvp_0000000000000000000000000000000000000000")); err != nil {
		t.Fatal(err)
	}
}

// snapshot takes a picture of the window, checks that its words can be read,
// and saves it when CV_PROMPT_PICTURES names a folder.
func snapshot(t *testing.T, d *dialog) {
	bounds := func(h uintptr) (r rect) {
		_, _, _ = user32.NewProc("GetWindowRect").Call(h, uintptr(unsafe.Pointer(&r)))
		return r
	}
	r := bounds(d.hwnd)
	w, h := int(r.R-r.L), int(r.B-r.T)
	if w <= 0 || h <= 0 {
		return // it has ended already, as a slow PC lets the short one do
	}
	dc, _, _ := pGetDC.Call(0)
	defer pReleaseDC.Call(0, dc)
	mem, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(dc)
	defer gdi32.NewProc("DeleteDC").Call(mem)
	bmp, _, _ := gdi32.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(w), uintptr(h))
	defer pDeleteObject.Call(bmp)
	old, _, _ := pSelectObject.Call(mem, bmp)
	_, _, _ = user32.NewProc("PrintWindow").Call(d.hwnd, mem, 2)
	_, _, _ = pSelectObject.Call(mem, old)
	head := struct {
		Size          uint32
		W, H          int32
		Planes, Bits  uint16
		Comp, Image   uint32
		XP, YP        int32
		Used, Matters uint32
	}{Size: 40, W: int32(w), H: -int32(h), Planes: 1, Bits: 32}
	px := make([]byte, w*h*4)
	_, _, _ = gdi32.NewProc("GetDIBits").Call(mem, bmp, 0, uintptr(h), uintptr(unsafe.Pointer(&px[0])), uintptr(unsafe.Pointer(&head)), 0)
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for i := 0; i < w*h; i++ {
		img.Set(i%w, i/w, color.RGBA{px[i*4+2], px[i*4+1], px[i*4], 255})
	}
	for _, c := range append(append([]*control{}, d.items...), d.buttons...) {
		on, _, _ := pIsEnabled.Call(c.hwnd)
		shown, _, _ := user32.NewProc("IsWindowVisible").Call(c.hwnd)
		if c.text == "" || on == 0 || shown == 0 {
			continue
		}
		b := bounds(c.hwnd)
		area := image.Rect(int(b.L-r.L), int(b.T-r.T), int(b.R-r.L), int(b.B-r.T))
		switch c.kind {
		case kCheck:
			area.Min.X += int(d.px(22)) // its words, not its box
		case kButton, kList:
			area = area.Inset(int(d.px(5))) // without the frame
			area.Max.X -= int(d.px(16))     // and the scroll bar
		}
		if got := contrast(img, area); got < 4.5 {
			t.Errorf("%q in %q has a contrast of %.1f, want 4.5", c.text, d.title, got)
		}
	}
	dir := os.Getenv("CV_PROMPT_PICTURES")
	if dir == "" {
		return
	}
	f, err := os.CreateTemp(dir, strings.Fields(d.title)[0]+"-*.png")
	if err == nil {
		_ = png.Encode(f, img)
		_ = f.Close()
		t.Log(filepath.Base(f.Name()))
	}
}

// contrast is WCAG's ratio between an area's most common colour and the one
// furthest from it.
func contrast(img *image.RGBA, area image.Rectangle) float64 {
	light := func(c color.RGBA) float64 {
		f := func(v uint8) float64 {
			x := float64(v) / 255
			if x <= 0.04045 {
				return x / 12.92
			}
			return math.Pow((x+0.055)/1.055, 2.4)
		}
		return 0.2126*f(c.R) + 0.7152*f(c.G) + 0.0722*f(c.B)
	}
	count := map[color.RGBA]int{}
	var back color.RGBA
	for y := area.Min.Y; y < area.Max.Y; y++ {
		for x := area.Min.X; x < area.Max.X; x++ {
			c := img.RGBAAt(x, y)
			if count[c]++; count[c] > count[back] {
				back = c
			}
		}
	}
	best := 1.0
	for c := range count {
		a, b := light(c), light(back)
		best = max(best, (max(a, b)+0.05)/(min(a, b)+0.05))
	}
	return best
}
