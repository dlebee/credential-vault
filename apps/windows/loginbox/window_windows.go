//go:build windows

package loginbox

import (
	"errors"
	"io"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/whp"
)

// The window, on the person's desktop. It only shows pictures and passes on
// what the person does: the browser itself runs in the service's VM.

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	kernel = windows.NewLazySystemDLL("kernel32.dll")
	dwm    = windows.NewLazySystemDLL("dwmapi.dll")

	pDefWindowProc = user32.NewProc("DefWindowProcW")
	pPostMessage   = user32.NewProc("PostMessageW")
	pInvalidate    = user32.NewProc("InvalidateRect")
	pKeyState      = user32.NewProc("GetKeyState")
	pStretch       = gdi32.NewProc("StretchDIBits")

	className = w16("CredentialVaultBrowser")
	classOnce sync.Once
	windowsMu sync.Mutex
	open      = map[uintptr]*window{}
)

func w16(s string) *uint16 { p, _ := windows.UTF16PtrFromString(s); return p }

func at[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }

type rect struct{ L, T, R, B int32 }

type window struct {
	hwnd  uintptr
	conn  io.ReadWriteCloser
	sendQ chan whp.Event

	mu     sync.Mutex
	w, h   int
	pix    []byte
	err    string
	x, y   uint32
	moved  bool
	hidden bool // the pointer: the guest draws its own
}

// Show opens a window titled title for the browser at the other end of conn,
// and returns when it is closed, by the person or by the other end.
func Show(title string, conn io.ReadWriteCloser) error {
	out := make(chan error, 1)
	go func() {
		runtime.LockOSThread() // the thread goes away with its window
		out <- show(title, conn)
	}()
	return <-out
}

const wmGone = 0x8001

func show(title string, conn io.ReadWriteCloser) error {
	defer conn.Close()
	_, _, _ = user32.NewProc("SetThreadDpiAwarenessContext").Call(^uintptr(3)) // per monitor, version 2
	inst, _, _ := kernel.NewProc("GetModuleHandleW").Call(0)
	classOnce.Do(func() {
		cur, _, _ := user32.NewProc("LoadCursorW").Call(0, 32512)
		ico, _, _ := user32.NewProc("LoadIconW").Call(inst, 3) // apps/windows/build puts it there
		c := struct {
			Size, Style                        uint32
			Proc                               uintptr
			ClsExtra, WndExtra                 int32
			Instance, Icon, Cursor, Background uintptr
			Menu, Name                         *uint16
			IconSm                             uintptr
		}{Icon: ico, Proc: syscall.NewCallback(proc), Instance: inst, Cursor: cur, Name: className}
		c.Size = uint32(unsafe.Sizeof(c))
		_, _, _ = user32.NewProc("RegisterClassExW").Call(at(&c))
	})
	const style = 0x00CF0000 // an ordinary window
	w := &window{conn: conn, sendQ: make(chan whp.Event, 1024)}
	h, _, _ := user32.NewProc("CreateWindowExW").Call(0, at(className), at(w16(title)), style, 0x80000000, 0x80000000, 1000, 680, 0, 0, inst, 0)
	if h == 0 {
		return errors.New("Windows did not make the window")
	}
	w.hwnd = h
	windowsMu.Lock()
	open[h] = w
	windowsMu.Unlock()
	defer func() {
		windowsMu.Lock()
		delete(open, h)
		windowsMu.Unlock()
	}()
	on := int32(1)
	_, _, _ = dwm.NewProc("DwmSetWindowAttribute").Call(h, 20, at(&on), 4) // a dark title bar

	// 1000 by 680 at 100%, as on the Mac, in the middle and within the screen.
	dpi, _, _ := user32.NewProc("GetDpiForWindow").Call(h)
	dpi = max(dpi, 96)
	// Before any size: the VM starts with the first size it gets.
	scale := uint32(1)
	if dpi >= 144 {
		scale = 2
	}
	w.send(whp.Event{Kind: whp.EventScale, A: scale})
	r := rect{0, 0, int32(1000 * dpi / 96), int32(680 * dpi / 96)}
	_, _, _ = user32.NewProc("AdjustWindowRectExForDpi").Call(at(&r), style, 0, 0, dpi)
	mon, _, _ := user32.NewProc("MonitorFromWindow").Call(h, 2)
	mi := struct {
		Size          uint32
		Monitor, Work rect
		Flags         uint32
	}{}
	mi.Size = uint32(unsafe.Sizeof(mi))
	_, _, _ = user32.NewProc("GetMonitorInfoW").Call(mon, at(&mi))
	ww, wh := min(r.R-r.L, mi.Work.R-mi.Work.L), min(r.B-r.T, mi.Work.B-mi.Work.T)
	_, _, _ = user32.NewProc("SetWindowPos").Call(h, 0, uintptr((mi.Work.L+mi.Work.R-ww)/2), uintptr((mi.Work.T+mi.Work.B-wh)/2), uintptr(ww), uintptr(wh), 0x14)

	w.size()
	_, _, _ = user32.NewProc("ShowWindow").Call(h, 5)
	_, _, _ = user32.NewProc("SetForegroundWindow").Call(h)

	gone := make(chan struct{})
	defer close(gone)
	go func() {
		for {
			select {
			case e := <-w.sendQ:
				if _, err := conn.Write(e.Bytes()); err != nil {
					return
				}
			case <-gone:
				return
			}
		}
	}()
	go func() {
		var s whp.Shown
		for whp.ReadShown(conn, &s) == nil {
			w.draw(&s)
		}
		_, _, _ = pPostMessage.Call(h, wmGone, 0, 0)
	}()

	var m struct {
		Hwnd           uintptr
		Message        uint32
		WParam, LParam uintptr
		Time           uint32
		X, Y           int32
		_              uint32
	}
	for {
		r, _, _ := user32.NewProc("GetMessageW").Call(at(&m), 0, 0, 0)
		if int32(r) <= 0 {
			return nil
		}
		_, _, _ = user32.NewProc("TranslateMessage").Call(at(&m))
		_, _, _ = user32.NewProc("DispatchMessageW").Call(at(&m))
	}
}

// send never waits: a browser that stopped reading must not hang the window.
func (w *window) send(e whp.Event) {
	select {
	case w.sendQ <- e:
	default:
	}
}

func (w *window) keys(ks [][2]uint32) {
	for _, k := range ks {
		w.send(whp.Event{Kind: whp.EventKey, A: k[0], B: k[1]})
	}
}

func (w *window) client() (int32, int32) {
	var r rect
	_, _, _ = user32.NewProc("GetClientRect").Call(w.hwnd, at(&r))
	return r.R, r.B
}

// size tells the browser how big the window is. Linux makes screens a multiple
// of 8 wide.
func (w *window) size() {
	if x, y := w.client(); x >= 64 && y >= 64 {
		w.send(whp.Event{Kind: whp.EventSize, A: uint32(x) &^ 7, B: uint32(y)})
	}
}

func (w *window) draw(s *whp.Shown) {
	w.mu.Lock()
	if w.w != s.W || w.h != s.H {
		w.w, w.h, w.pix = s.W, s.H, make([]byte, s.W*s.H*4)
	}
	for y := range s.Area.H {
		copy(w.pix[((s.Y+y)*w.w+s.X)*4:], s.Pix[y*s.Area.W*4:(y+1)*s.Area.W*4])
	}
	w.hidden = true
	w.mu.Unlock()
	x, y := w.client()
	if part := (rect{int32(s.X), int32(s.Y), int32(s.X + s.Area.W), int32(s.Y + s.Area.H)}); w.exact(x, y) {
		_, _, _ = pInvalidate.Call(w.hwnd, at(&part), 0)
	} else {
		_, _, _ = pInvalidate.Call(w.hwnd, 0, 0)
	}
}

// exact says whether the picture is as big as the window, a few pixels aside.
func (w *window) exact(x, y int32) bool { return int(x)-w.w >= 0 && int(x)-w.w < 8 && int(y) == w.h }

func (w *window) paint(dc uintptr) {
	x, y := w.client()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.pix == nil {
		r := rect{0, 0, x, y}
		b, _, _ := gdi32.NewProc("CreateSolidBrush").Call(0x1f1a17)
		_, _, _ = user32.NewProc("FillRect").Call(dc, at(&r), b)
		_, _, _ = gdi32.NewProc("DeleteObject").Call(b)
		dpi, _, _ := user32.NewProc("GetDpiForWindow").Call(w.hwnd)
		f, _, _ := gdi32.NewProc("CreateFontW").Call(uintptr(-int32(15*dpi/96)), 0, 0, 0, 400, 0, 0, 0, 1, 0, 0, 5, 0, at(w16("Segoe UI")))
		old, _, _ := gdi32.NewProc("SelectObject").Call(dc, f)
		_, _, _ = gdi32.NewProc("SetBkMode").Call(dc, 1)
		_, _, _ = gdi32.NewProc("SetTextColor").Call(dc, 0xaea59a)
		_, _, _ = user32.NewProc("DrawTextW").Call(dc, at(w16("Starting the throwaway browser…")), ^uintptr(0), at(&r), 0x25)
		_, _, _ = gdi32.NewProc("SelectObject").Call(dc, old)
		_, _, _ = gdi32.NewProc("DeleteObject").Call(f)
		return
	}
	tw, th := x, y
	if w.exact(x, y) {
		tw = int32(w.w)
		if side := (rect{tw, 0, x, y}); tw < x {
			b, _, _ := gdi32.NewProc("GetStockObject").Call(4) // black
			_, _, _ = user32.NewProc("FillRect").Call(dc, at(&side), b)
		}
	}
	bi := struct {
		Size         uint32
		W, H         int32
		Planes, Bits uint16
		Rest         [6]uint32
	}{Size: 40, W: int32(w.w), H: -int32(w.h), Planes: 1, Bits: 32}
	_, _, _ = gdi32.NewProc("SetStretchBltMode").Call(dc, 4)
	_, _, _ = pStretch.Call(dc, 0, 0, uintptr(tw), uintptr(th), 0, 0, uintptr(w.w), uintptr(w.h), at(&w.pix[0]), at(&bi), 0, 0x00CC0020)
}

func held(vk uintptr) bool { r, _, _ := pKeyState.Call(vk); return int16(r) < 0 }

func (w *window) pointer(lp uintptr) {
	x, y := w.client()
	px, py := int32(int16(lp)), int32(int16(lp>>16))
	place := func(p, n int32) uint32 { return uint32(max(0, min(p, n-1)) * whp.MaxPointer / max(n-1, 1)) }
	if a, b := place(px, x), place(py, y); !w.moved || a != w.x || b != w.y {
		w.x, w.y, w.moved = a, b, true
		w.send(whp.Event{Kind: whp.EventPointer, A: a, B: b})
	}
}

func proc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	windowsMu.Lock()
	w := open[h]
	windowsMu.Unlock()
	other := func() uintptr { r, _, _ := pDefWindowProc.Call(h, uintptr(msg), wp, lp); return r }
	if w == nil {
		return other()
	}
	button := func(code, down uint32) uintptr {
		w.pointer(lp)
		w.send(whp.Event{Kind: whp.EventButton, A: code, B: down})
		if down == 1 {
			_, _, _ = user32.NewProc("SetCapture").Call(h)
		} else if wp&0x13 == 0 { // no other button is down
			_, _, _ = user32.NewProc("ReleaseCapture").Call()
		}
		return 0
	}
	switch msg {
	case 0x0002: // destroyed
		_, _, _ = user32.NewProc("PostQuitMessage").Call(0)
		return 0
	case wmGone:
		_, _, _ = user32.NewProc("DestroyWindow").Call(h)
		return 0
	case 0x0005: // size; 1 is minimized
		if wp != 1 {
			w.size()
			_, _, _ = pInvalidate.Call(h, 0, 0)
		}
		return 0
	case 0x0024: // the smallest size
		dpi, _, _ := user32.NewProc("GetDpiForWindow").Call(h)
		//nolint:govet // Windows' own pointer, good for this call
		p := *(**[10]int32)(unsafe.Pointer(&lp))
		p[6], p[7] = int32(480*dpi/96), int32(360*dpi/96)
		return 0
	case 0x02E0: // moved to a screen with other dots per inch
		//nolint:govet // Windows' own pointer, good for this call
		r := *(**rect)(unsafe.Pointer(&lp))
		_, _, _ = user32.NewProc("SetWindowPos").Call(h, 0, uintptr(r.L), uintptr(r.T), uintptr(r.R-r.L), uintptr(r.B-r.T), 0x14)
		return 0
	case 0x0014:
		return 1
	case 0x000F: // paint
		var ps [72]byte
		dc, _, _ := user32.NewProc("BeginPaint").Call(h, at(&ps[0]))
		w.paint(dc)
		_, _, _ = user32.NewProc("EndPaint").Call(h, at(&ps[0]))
		return 0
	case 0x0020: // the pointer's shape
		if lp&0xffff == 1 && w.hidden {
			_, _, _ = user32.NewProc("SetCursor").Call(0)
			return 1
		}
	case 0x0200:
		w.pointer(lp)
		return 0
	case 0x0201, 0x0203:
		return button(0x110, 1)
	case 0x0202:
		return button(0x110, 0)
	case 0x0204, 0x0206:
		return button(0x111, 1)
	case 0x0205:
		return button(0x111, 0)
	case 0x0207, 0x0209:
		return button(0x112, 1)
	case 0x0208:
		return button(0x112, 0)
	case 0x020A: // the wheel
		w.send(whp.Event{Kind: whp.EventWheel, B: uint32(int32(int16(wp >> 16)))})
		return 0
	case 0x020E:
		w.send(whp.Event{Kind: whp.EventWheel, A: uint32(int32(int16(wp >> 16)))})
		return 0
	case 0x0100, 0x0104: // a key; 0x0104 is one with Alt
		if msg == 0x0104 && wp == 0x73 { // Alt+F4
			break
		}
		if ks := pressed(uint32(wp), held(0x10), held(0x11), held(0x12)); ks != nil {
			w.keys(ks)
			return 0
		}
		if msg == 0x0100 {
			return 0
		}
	case 0x0102: // a character
		if !(held(0x11) && !held(0x12)) && wp >= ' ' {
			w.keys(typed(rune(wp)))
		}
		return 0
	}
	return other()
}
