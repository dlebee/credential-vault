//go:build windows

package webauthn

import (
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows brings the window its prompt belongs to in front. When the person is
// not in the app's window (they pressed Unlock in the buddy), the prompt gets
// a window of its own instead: a dot nobody sees, in the middle of the screen.

var (
	user32      = windows.NewLazySystemDLL("user32.dll")
	procDef     = user32.NewProc("DefWindowProcW")
	anchorClass = wide("CredentialVaultAnchor")
	anchorOnce  sync.Once
)

// attach is the window a prompt belongs to, until done.
func (d *Desk) attach() (h uintptr, done func()) {
	front := windows.GetForegroundWindow()
	if d.Owner == nil {
		return uintptr(front), func() {}
	}
	if own := d.Owner(); own != 0 && own == front {
		return uintptr(own), func() {}
	}
	if h, done := anchor(front); h != 0 {
		return h, done
	}
	return uintptr(front), func() {}
}

// anchor makes the dot on the screen that front is on.
func anchor(front windows.HWND) (uintptr, func()) {
	made := make(chan uintptr)
	go func() {
		runtime.LockOSThread() // the thread goes away with its window
		_, _, _ = user32.NewProc("SetThreadDpiAwarenessContext").Call(^uintptr(3))
		inst, _, _ := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetModuleHandleW").Call(0)
		anchorOnce.Do(func() {
			c := struct {
				Size, Style                        uint32
				Proc                               uintptr
				ClsExtra, WndExtra                 int32
				Instance, Icon, Cursor, Background uintptr
				Menu, Name                         *uint16
				IconSm                             uintptr
			}{Instance: inst, Name: anchorClass, Proc: syscall.NewCallback(func(h uintptr, m uint32, w, l uintptr) uintptr {
				if m == 2 { // destroyed
					_, _, _ = user32.NewProc("PostQuitMessage").Call(0)
					return 0
				}
				r, _, _ := procDef.Call(h, uintptr(m), w, l)
				return r
			})}
			c.Size = uint32(unsafe.Sizeof(c))
			_, _, _ = user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&c)))
		})
		mon, _, _ := user32.NewProc("MonitorFromWindow").Call(uintptr(front), 1)
		mi := struct {
			Size          uint32
			Monitor, Work struct{ L, T, R, B int32 }
			Flags         uint32
		}{}
		mi.Size = uint32(unsafe.Sizeof(mi))
		_, _, _ = user32.NewProc("GetMonitorInfoW").Call(mon, uintptr(unsafe.Pointer(&mi)))
		x, y := (mi.Work.L+mi.Work.R)/2, (mi.Work.T+mi.Work.B)/2
		// Layered, see-through for the mouse, on no taskbar.
		h, _, _ := user32.NewProc("CreateWindowExW").Call(0x80000|0x20|0x80, uintptr(unsafe.Pointer(anchorClass)),
			uintptr(unsafe.Pointer(wide("Credential Vault"))), 0x80000000, uintptr(x), uintptr(y), 1, 1, 0, 0, inst, 0)
		if h != 0 {
			_, _, _ = user32.NewProc("SetLayeredWindowAttributes").Call(h, 0, 1, 2)
			_, _, _ = user32.NewProc("ShowWindow").Call(h, 5)
			_, _, _ = user32.NewProc("SetForegroundWindow").Call(h) // the prompt may then take the keyboard
		}
		made <- h
		var m [64]byte
		for h != 0 {
			if r, _, _ := user32.NewProc("GetMessageW").Call(uintptr(unsafe.Pointer(&m[0])), 0, 0, 0); int32(r) <= 0 {
				return
			}
			_, _, _ = user32.NewProc("DispatchMessageW").Call(uintptr(unsafe.Pointer(&m[0])))
		}
	}()
	h := <-made
	return h, func() { _, _, _ = user32.NewProc("PostMessageW").Call(h, 0x10, 0, 0) } // closes it
}
