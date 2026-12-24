//go:build windows

package loginbox

import (
	"image"
	"image/png"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/dlebee/credential-vault/apps/windows/testdesk"
	"github.com/dlebee/credential-vault/apps/windows/whp"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == whp.BoxArg {
		os.Exit(whp.BoxHost())
	}
	testdesk.Own()
	os.Exit(m.Run())
}

func theWindow(t *testing.T) *window {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		windowsMu.Lock()
		for _, w := range open {
			windowsMu.Unlock()
			return w
		}
		windowsMu.Unlock()
	}
	t.Fatal("no window")
	return nil
}

func (w *window) say(msg uint32, wp, lp uintptr) {
	_, _, _ = user32.NewProc("SendMessageW").Call(w.hwnd, uintptr(msg), wp, lp)
}

// picture is what the window shows.
func (w *window) picture(t *testing.T, name string) *image.NRGBA {
	t.Helper()
	x, y := w.client()
	dc, _, _ := user32.NewProc("GetDC").Call(w.hwnd)
	defer user32.NewProc("ReleaseDC").Call(w.hwnd, dc)
	mem, _, _ := gdi32.NewProc("CreateCompatibleDC").Call(dc)
	defer gdi32.NewProc("DeleteDC").Call(mem)
	bmp, _, _ := gdi32.NewProc("CreateCompatibleBitmap").Call(dc, uintptr(x), uintptr(y))
	defer gdi32.NewProc("DeleteObject").Call(bmp)
	old, _, _ := gdi32.NewProc("SelectObject").Call(mem, bmp)
	w.paint(mem)
	_, _, _ = gdi32.NewProc("SelectObject").Call(mem, old)
	bi := struct {
		Size         uint32
		W, H         int32
		Planes, Bits uint16
		Rest         [6]uint32
	}{Size: 40, W: x, H: -y, Planes: 1, Bits: 32}
	img := image.NewNRGBA(image.Rect(0, 0, int(x), int(y)))
	_, _, _ = gdi32.NewProc("GetDIBits").Call(mem, bmp, 0, uintptr(y), uintptr(unsafe.Pointer(&img.Pix[0])), uintptr(unsafe.Pointer(&bi)), 0)
	for i := 0; i < len(img.Pix); i += 4 {
		img.Pix[i], img.Pix[i+2], img.Pix[i+3] = img.Pix[i+2], img.Pix[i], 255
	}
	if to := os.Getenv("CV_WINDOW_PICTURES"); to != "" {
		if f, err := os.Create(filepath.Join(to, name)); err == nil {
			_ = png.Encode(f, img)
			_ = f.Close()
		}
	}
	return img
}

func TestWindow(t *testing.T) {
	here, there := net.Pipe()
	ended := make(chan error, 1)
	go func() { ended <- Show("A sign-in (throwaway browser)", there) }()
	events := make(chan whp.Event, 100)
	go func() {
		defer close(events)
		for {
			e, err := whp.ReadEvent(here)
			if err != nil {
				return
			}
			events <- e
		}
	}()
	next := func() whp.Event {
		t.Helper()
		select {
		case e := <-events:
			return e
		case <-time.After(5 * time.Second):
			t.Fatal("no event")
			return whp.Event{}
		}
	}
	if e := next(); e.Kind != whp.EventScale || e.A < 1 || e.A > 2 {
		t.Fatal(e)
	}
	size := next()
	if size.Kind != whp.EventSize || size.A%8 != 0 || size.A < 480 || size.B < 360 {
		t.Fatal(size)
	}
	w := theWindow(t)
	w.picture(t, "browser-starting.png")
	pw, ph := int(size.A), int(size.B)
	s := whp.Shown{W: pw, H: ph, Area: whp.Area{W: pw, H: ph}, Pix: make([]byte, pw*ph*4)}
	for i := 0; i < len(s.Pix); i += 4 {
		s.Pix[i], s.Pix[i+1], s.Pix[i+2] = 10, 20, 200 // blue, green, red
	}
	if err := whp.WriteShown(here, s); err != nil {
		t.Fatal(err)
	}
	s.Area, s.Pix = whp.Area{X: 100, Y: 50, W: 2, H: 2}, make([]byte, 16)
	if err := whp.WriteShown(here, s); err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	img := w.picture(t, "browser-drawn.png")
	if c := img.NRGBAAt(5, 5); c.R != 200 || c.G != 20 || c.B != 10 {
		t.Error("the picture is", c)
	}
	if c := img.NRGBAAt(101, 51); c.R != 0 {
		t.Error("the part is", c)
	}

	for len(events) > 0 { // sizes from being shown
		<-events
	}
	w.say(0x0201, 1, 0) // press at the top left
	w.say(0x0202, 0, 0)
	w.say(0x0102, 'A', 0)
	w.say(0x0100, 0x0d, 0)
	w.say(0x020A, 120<<16, 0)
	for i, want := range []whp.Event{
		{Kind: 'p'}, {Kind: 'b', A: 0x110, B: 1}, {Kind: 'b', A: 0x110},
		{Kind: 'k', A: 42, B: 1}, {Kind: 'k', A: 30, B: 1}, {Kind: 'k', A: 30}, {Kind: 'k', A: 42},
		{Kind: 'k', A: 28, B: 1}, {Kind: 'k', A: 28}, {Kind: 'w', B: 120},
	} {
		if e := next(); e != want {
			t.Fatalf("event %d: %+v, want %+v", i, e, want)
		}
	}
	w.say(0x0010, 0, 0) // the person closes it
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("still open")
	}
	if _, ok := <-events; ok {
		for range events {
		}
	}

	// The browser ends: its window goes away.
	here, there = net.Pipe()
	go func() { ended <- Show("x", there) }()
	theWindow(t)
	_ = here.Close()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("still open")
	}
}
