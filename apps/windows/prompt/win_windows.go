//go:build windows

package prompt

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// A small window toolkit: a column of texts and fields with a row of buttons,
// made of Windows' own controls so screen readers and keyboards work.

var (
	user32 = windows.NewLazySystemDLL("user32.dll")
	gdi32  = windows.NewLazySystemDLL("gdi32.dll")
	dwm    = windows.NewLazySystemDLL("dwmapi.dll")
	kernel = windows.NewLazySystemDLL("kernel32.dll")

	pRegisterClass   = user32.NewProc("RegisterClassExW")
	pCreateWindow    = user32.NewProc("CreateWindowExW")
	pDefWindowProc   = user32.NewProc("DefWindowProcW")
	pDestroyWindow   = user32.NewProc("DestroyWindow")
	pShowWindow      = user32.NewProc("ShowWindow")
	pSetForeground   = user32.NewProc("SetForegroundWindow")
	pGetMessage      = user32.NewProc("GetMessageW")
	pTranslate       = user32.NewProc("TranslateMessage")
	pDispatch        = user32.NewProc("DispatchMessageW")
	pIsDialogMessage = user32.NewProc("IsDialogMessageW")
	pPostMessage     = user32.NewProc("PostMessageW")
	pSendMessage     = user32.NewProc("SendMessageW")
	pPostQuit        = user32.NewProc("PostQuitMessage")
	pSetWindowText   = user32.NewProc("SetWindowTextW")
	pGetWindowText   = user32.NewProc("GetWindowTextW")
	pGetTextLength   = user32.NewProc("GetWindowTextLengthW")
	pEnableWindow    = user32.NewProc("EnableWindow")
	pIsEnabled       = user32.NewProc("IsWindowEnabled")
	pSetFocus        = user32.NewProc("SetFocus")
	pGetFocus        = user32.NewProc("GetFocus")
	pInvalidate      = user32.NewProc("InvalidateRect")
	pGetDC           = user32.NewProc("GetDC")
	pReleaseDC       = user32.NewProc("ReleaseDC")
	pDrawText        = user32.NewProc("DrawTextW")
	pFillRect        = user32.NewProc("FillRect")
	pFrameRect       = user32.NewProc("FrameRect")
	pDrawFocusRect   = user32.NewProc("DrawFocusRect")
	pAdjustRect      = user32.NewProc("AdjustWindowRectExForDpi")
	pDpiSystem       = user32.NewProc("GetDpiForSystem")
	pThreadDpi       = user32.NewProc("SetThreadDpiAwarenessContext")
	pMonitorFrom     = user32.NewProc("MonitorFromWindow")
	pMonitorInfo     = user32.NewProc("GetMonitorInfoW")
	pAffinity        = user32.NewProc("SetWindowDisplayAffinity")
	pLoadCursor      = user32.NewProc("LoadCursorW")
	pForeground      = user32.NewProc("GetForegroundWindow")
	pOpenClipboard   = user32.NewProc("OpenClipboard")
	pEmptyClipboard  = user32.NewProc("EmptyClipboard")
	pSetClipboard    = user32.NewProc("SetClipboardData")
	pCloseClipboard  = user32.NewProc("CloseClipboard")
	pRegisterFormat  = user32.NewProc("RegisterClipboardFormatW")
	pGlobalAlloc     = kernel.NewProc("GlobalAlloc")
	pGlobalLock      = kernel.NewProc("GlobalLock")
	pGlobalUnlock    = kernel.NewProc("GlobalUnlock")
	pModule          = kernel.NewProc("GetModuleHandleW")
	pCreateFont      = gdi32.NewProc("CreateFontW")
	pSelectObject    = gdi32.NewProc("SelectObject")
	pDeleteObject    = gdi32.NewProc("DeleteObject")
	pSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	pSetTextColor    = gdi32.NewProc("SetTextColor")
	pSetBkColor      = gdi32.NewProc("SetBkColor")
	pSetBkMode       = gdi32.NewProc("SetBkMode")
	pDwmAttribute    = dwm.NewProc("DwmSetWindowAttribute")
)

const (
	wmDestroy    = 0x0002
	wmClose      = 0x0010
	wmDrawItem   = 0x002B
	wmSetFont    = 0x0030
	wmCommand    = 0x0111
	wmColorEdit  = 0x0133
	wmColorBtn   = 0x0135
	wmColorStat  = 0x0138
	wmApp        = 0x8000
	wmCancelled  = wmApp + 1
	wmRun        = wmApp + 2
	emLimitText  = 0x00C5
	bmGetCheck   = 0x00F0
	bmClick      = 0x00F5
	wsChild      = 0x40000000
	wsVisible    = 0x10000000
	wsTabStop    = 0x00010000
	wsVScroll    = 0x00200000
	wsPopup      = 0x80000000
	wsCaption    = 0x00C00000
	wsSysMenu    = 0x00080000
	wsClip       = 0x02000000
	exTopmost    = 0x00000008
	esPassword   = 0x0020
	esMultiline  = 0x0004
	esReadOnly   = 0x0800
	esAutoH      = 0x0080
	esAutoV      = 0x0040
	esWantReturn = 0x1000
	ssNoPrefix   = 0x0080
	bsOwnerDraw  = 0x000B
	bsCheckbox   = 0x0003
	bsMultiline  = 0x2000
	dtCalc       = 0x0400
	dtWrap       = 0x0010
	dtNoPrefix   = 0x0800
	dtCenter     = 0x0001
	dtMiddle     = 0x0004
	dtSingle     = 0x0020
	hideCapture  = 0x11 // WDA_EXCLUDEFROMCAPTURE
)

type rect struct{ L, T, R, B int32 }

type wndClass struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background uintptr
	Menu, Name                         *uint16
	IconSm                             uintptr
}

type message struct {
	Hwnd           uintptr
	Message        uint32
	WParam, LParam uintptr
	Time           uint32
	X, Y           int32
	_              uint32
}

type drawItem struct {
	CtlType, CtlID, ItemID, Action, State uint32
	Hwnd, DC                              uintptr
	Rect                                  rect
	Data                                  uintptr
}

type monitorInfo struct {
	Size          uint32
	Monitor, Work rect
	Flags         uint32
}

// theme is the colour tokens of ui/src/tokens.css, as 0xBBGGRR.
type theme struct{ surface, field, line, ink, muted, accent, onAccent uintptr }

var (
	darkTheme  = theme{0x1f1a17, 0x181411, 0x62544a, 0xf0f2ee, 0xaea59a, 0x99d65c, 0x151f0b}
	lightTheme = theme{0xffffff, 0xf5f7f4, 0x959a8f, 0x181411, 0x635a4f, 0x527a1f, 0xffffff}
)

type kind int

const (
	kHeading kind = iota
	kText         // muted
	kStrong
	kLabel
	kField
	kArea
	kList
	kCheck
	kWords
	kButton
)

type control struct {
	kind    kind
	text    string
	lines   int  // kArea, kList
	secret  bool // kField: dots
	primary bool
	off     bool
	click   func()
	hwnd    uintptr
	id      uintptr
}

// dialog is one window. Its methods belong to its own thread, except post.
type dialog struct {
	title    string
	items    []*control
	buttons  []*control // left to right
	theme    theme
	dark     bool
	hwnd     uintptr
	dpi      int32
	brushes  [2]uintptr // surface, field
	fonts    map[kind]uintptr
	err      error
	ended    bool
	cancel   *control
	firstRow *control
}

var (
	dialogs   sync.Map // hwnd → *dialog
	classOnce sync.Once
	className = w16("CredentialVaultPrompt")
	// oneAtATime keeps two prompts from covering each other.
	oneAtATime sync.Mutex
	// probe lets tests drive a window; nil in the app.
	probe func(*dialog)
)

func w16(s string) *uint16  { p, _ := windows.UTF16PtrFromString(s); return p }
func ptr(p *uint16) uintptr { return uintptr(unsafe.Pointer(p)) }

func (d *dialog) add(c *control) *control { d.items = append(d.items, c); return c }

func (d *dialog) button(text string, primary bool, click func()) *control {
	c := &control{kind: kButton, text: text, primary: primary, click: click}
	d.buttons = append(d.buttons, c)
	return c
}

// end closes the window; run returns err.
func (d *dialog) end(err error) {
	if d.ended {
		return
	}
	d.ended, d.err = true, err
	_, _, _ = pDestroyWindow.Call(d.hwnd)
}

func (d *dialog) px(n int32) int32 { return n * d.dpi / 96 }

// run shows the window until it ends or ctx does.
func (d *dialog) run(ctx context.Context) error {
	oneAtATime.Lock()
	defer oneAtATime.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	out := make(chan error, 1)
	go func() { // the thread goes away with its window: it is never unlocked
		runtime.LockOSThread()
		out <- d.loop(ctx)
	}()
	return <-out
}

func (d *dialog) loop(ctx context.Context) error {
	_, _, _ = pThreadDpi.Call(^uintptr(3)) // per monitor, version 2
	inst, _, _ := pModule.Call(0)
	classOnce.Do(func() {
		cur, _, _ := pLoadCursor.Call(0, 32512)
		c := wndClass{Proc: syscall.NewCallback(wndProc), Instance: inst, Cursor: cur, Name: className}
		c.Size = uint32(unsafe.Sizeof(c))
		_, _, _ = pRegisterClass.Call(uintptr(unsafe.Pointer(&c)))
	})
	dpi, _, _ := pDpiSystem.Call()
	d.dpi = max(int32(dpi), 96)
	d.theme = lightTheme
	if d.dark {
		d.theme = darkTheme
	}
	d.brushes[0], _, _ = pSolidBrush.Call(d.theme.surface)
	d.brushes[1], _, _ = pSolidBrush.Call(d.theme.field)
	font := func(size int32, weight uintptr, face string) uintptr {
		f, _, _ := pCreateFont.Call(uintptr(-d.px(size)), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, ptr(w16(face)))
		return f
	}
	normal, strong := font(14, 400, "Segoe UI"), font(14, 600, "Segoe UI")
	big, small, mono := font(20, 600, "Segoe UI"), font(12, 600, "Segoe UI"), font(15, 400, "Consolas")
	d.fonts = map[kind]uintptr{kHeading: big, kText: normal, kStrong: strong, kLabel: small, kField: mono, kArea: mono, kList: mono,
		kCheck: normal, kWords: mono, kButton: strong}
	defer func() {
		for _, o := range []uintptr{normal, strong, big, small, mono, d.brushes[0], d.brushes[1]} {
			_, _, _ = pDeleteObject.Call(o)
		}
	}()

	const style, ex = wsPopup | wsCaption | wsSysMenu | wsClip, exTopmost
	w := d.px(480)
	h, _, _ := pCreateWindow.Call(ex, ptr(className), ptr(w16(d.title)), style, 0, 0, uintptr(w), 100, 0, 0, inst, 0)
	if h == 0 {
		return errors.New("Windows did not make the window")
	}
	d.hwnd = h
	dialogs.Store(h, d)
	defer dialogs.Delete(h)
	if d.dark {
		on := int32(1)
		_, _, _ = pDwmAttribute.Call(h, 20, uintptr(unsafe.Pointer(&on)), 4)
	}
	if probe == nil {
		// Screen sharing and screenshot programs see nothing here.
		_, _, _ = pAffinity.Call(h, hideCapture)
	}
	if all := d.px(48) + d.buttonsWidth(); all > w {
		w = all
	}
	height := d.layout(inst, w)

	r := rect{0, 0, w, height}
	_, _, _ = pAdjustRect.Call(uintptr(unsafe.Pointer(&r)), style, 0, ex, uintptr(d.dpi))
	fg, _, _ := pForeground.Call()
	mon, _, _ := pMonitorFrom.Call(fg, 1)
	mi := monitorInfo{}
	mi.Size = uint32(unsafe.Sizeof(mi))
	_, _, _ = pMonitorInfo.Call(mon, uintptr(unsafe.Pointer(&mi)))
	ww, wh := r.R-r.L, r.B-r.T
	x, y := (mi.Work.L+mi.Work.R-ww)/2, (mi.Work.T+mi.Work.B-wh)/3
	show := uintptr(5)
	if probe != nil {
		x, y, show = -20000, 0, 4 // off the screen, without taking the keyboard
	}
	_, _, _ = user32.NewProc("SetWindowPos").Call(h, 0, uintptr(x), uintptr(max(y, mi.Work.T)), uintptr(ww), uintptr(wh), 0x14)
	_, _, _ = pShowWindow.Call(h, show)
	_, _, _ = user32.NewProc("RedrawWindow").Call(h, 0, 0, 0x185) // all of it, now
	if probe == nil {
		_, _, _ = pSetForeground.Call(h)
	}
	if d.firstRow != nil {
		_, _, _ = pSetFocus.Call(d.firstRow.hwnd)
	}

	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-stop:
		case <-ctx.Done():
			_, _, _ = pPostMessage.Call(h, wmCancelled, 0, 0)
		}
	}()
	if probe != nil {
		go probe(d)
	}
	var m message
	for {
		r, _, _ := pGetMessage.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		if int32(r) <= 0 {
			break
		}
		if ok, _, _ := pIsDialogMessage.Call(h, uintptr(unsafe.Pointer(&m))); ok != 0 {
			continue
		}
		_, _, _ = pTranslate.Call(uintptr(unsafe.Pointer(&m)))
		_, _, _ = pDispatch.Call(uintptr(unsafe.Pointer(&m)))
	}
	if ctx.Err() != nil && errors.Is(d.err, port.ErrCancelled) {
		return ctx.Err()
	}
	return d.err
}

func (d *dialog) measure(text string, f uintptr, w int32) int32 {
	dc, _, _ := pGetDC.Call(d.hwnd)
	defer pReleaseDC.Call(d.hwnd, dc)
	old, _, _ := pSelectObject.Call(dc, f)
	r := rect{0, 0, w, 0}
	_, _, _ = pDrawText.Call(dc, ptr(w16(text)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), dtCalc|dtWrap|dtNoPrefix)
	_, _, _ = pSelectObject.Call(dc, old)
	return r.B
}

func (d *dialog) width(text string, f uintptr) int32 {
	dc, _, _ := pGetDC.Call(d.hwnd)
	defer pReleaseDC.Call(d.hwnd, dc)
	old, _, _ := pSelectObject.Call(dc, f)
	r := rect{}
	_, _, _ = pDrawText.Call(dc, ptr(w16(text)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), dtCalc|dtSingle|dtNoPrefix)
	_, _, _ = pSelectObject.Call(dc, old)
	return r.R
}

func (d *dialog) buttonWidth(c *control) int32 {
	return max(d.width(c.text, d.fonts[kButton])+d.px(32), d.px(88))
}

func (d *dialog) buttonsWidth() (w int32) {
	for _, c := range d.buttons {
		w += d.buttonWidth(c) + d.px(8)
	}
	return w - d.px(8)
}

func (d *dialog) child(c *control, class string, ex, style uintptr, x, y, w, h int32, id int, inst uintptr) {
	c.id = uintptr(id)
	text := c.text
	c.hwnd, _, _ = pCreateWindow.Call(ex, ptr(w16(class)), ptr(w16(text)), wsChild|wsVisible|style, uintptr(x), uintptr(y), uintptr(w), uintptr(h),
		d.hwnd, c.id, inst, 0)
	_, _, _ = pSendMessage.Call(c.hwnd, wmSetFont, d.fonts[c.kind], 1)
	if c.off {
		_, _, _ = pEnableWindow.Call(c.hwnd, 0)
	}
}

// layout makes the controls and returns the height of the window's inside.
func (d *dialog) layout(inst uintptr, w int32) int32 {
	pad, y := d.px(24), d.px(20)
	inner := w - 2*pad
	id := 100
	for _, c := range d.items {
		id++
		f := d.fonts[c.kind]
		switch c.kind {
		case kHeading, kText, kStrong, kLabel, kWords:
			h := d.measure(c.text, f, inner)
			d.child(c, "STATIC", 0, ssNoPrefix, pad, y, inner, h, id, inst)
			gap := int32(14)
			if c.kind == kLabel {
				gap = 5
			} else if c.kind == kHeading {
				gap = 8
			}
			y += h + d.px(gap)
		case kField, kArea, kList:
			style, h := uintptr(wsTabStop|esAutoH), d.px(28)
			if c.kind != kField {
				style, h = wsTabStop|esMultiline|esAutoV, d.px(20)*int32(c.lines)+d.px(8)
			}
			if c.kind == kList {
				style |= esReadOnly | wsVScroll
			}
			if c.secret {
				style |= esPassword
			}
			d.child(c, "EDIT", 0x200, style, pad, y, inner, h, id, inst)
			_, _, _ = pSendMessage.Call(c.hwnd, emLimitText, maxTyped, 0)
			if d.firstRow == nil && c.kind != kList {
				d.firstRow = c
			}
			y += h + d.px(14)
		case kCheck:
			h := d.measure(c.text, f, inner-d.px(24))
			d.child(c, "BUTTON", 0, wsTabStop|bsCheckbox|bsMultiline, pad, y, inner, max(h, d.px(20)), id, inst)
			y += max(h, d.px(20)) + d.px(14)
		}
	}
	y += d.px(4)
	x := w - pad
	for i := len(d.buttons) - 1; i >= 0; i-- { // from the right
		c := d.buttons[i]
		bw := d.buttonWidth(c)
		x -= bw
		c.kind = kButton
		d.child(c, "BUTTON", 0, wsTabStop|bsOwnerDraw, x, y, bw, d.px(34), 200+i, inst)
		x -= d.px(8)
	}
	if d.firstRow == nil && len(d.buttons) > 0 {
		d.firstRow = d.cancel // Enter must not approve by accident
	}
	return y + d.px(34) + d.px(18)
}

func (d *dialog) enable(c *control, on bool) {
	v := uintptr(0)
	if on {
		v = 1
	}
	_, _, _ = pEnableWindow.Call(c.hwnd, v)
	_, _, _ = pInvalidate.Call(c.hwnd, 0, 1)
}

func (d *dialog) setText(c *control, s string) {
	_, _, _ = pSetWindowText.Call(c.hwnd, ptr(w16(s)))
}

const maxTyped = 16 << 10

// value takes a field's text as UTF-8 and empties the field. The caller wipes
// what it gets.
func (d *dialog) value(c *control) []byte {
	n, _, _ := pGetTextLength.Call(c.hwnd)
	b := make([]uint16, n+1)
	defer clear(b)
	got, _, _ := pGetWindowText.Call(c.hwnd, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)))
	d.setText(c, "")
	return narrow(b[:got])
}

func (d *dialog) empty(c *control) bool {
	n, _, _ := pGetTextLength.Call(c.hwnd)
	return n == 0
}

func (d *dialog) checked(c *control) bool {
	v, _, _ := pSendMessage.Call(c.hwnd, bmGetCheck, 0, 0)
	return v == 1
}

// press runs a button as a click would.
func (d *dialog) press(c *control) {
	if on, _, _ := pIsEnabled.Call(c.hwnd); on != 0 && c.click != nil {
		c.click()
	}
}

func (d *dialog) primary() *control {
	for _, c := range d.buttons {
		if c.primary {
			return c
		}
	}
	return nil
}

func wndProc(h uintptr, msg uint32, wp, lp uintptr) uintptr {
	v, ok := dialogs.Load(h)
	if !ok {
		r, _, _ := pDefWindowProc.Call(h, uintptr(msg), wp, lp)
		return r
	}
	d := v.(*dialog)
	switch msg {
	case wmCommand:
		id, code := wp&0xffff, wp>>16
		switch {
		case lp == 0 && id == 2: // Escape
			d.end(port.ErrCancelled)
			return 0
		case lp == 0 && id == 1: // Enter
			focus, _, _ := pGetFocus.Call()
			for _, c := range d.buttons {
				if c.hwnd == focus {
					d.press(c)
					return 0
				}
			}
			if c := d.primary(); c != nil {
				d.press(c)
			}
			return 0
		case code == 0:
			for _, c := range append(d.items, d.buttons...) {
				if c.id == id && c.hwnd == lp {
					d.press(c)
				}
			}
			return 0
		}
	case wmClose, wmCancelled:
		d.end(port.ErrCancelled)
		return 0
	case wmDestroy:
		if !d.ended {
			d.ended, d.err = true, port.ErrCancelled
		}
		_, _, _ = pPostQuit.Call(0)
		return 0
	case wmColorStat, wmColorEdit, wmColorBtn:
		color, back, brush := d.theme.ink, d.theme.surface, d.brushes[0]
		for _, c := range d.items {
			if c.hwnd == lp {
				switch c.kind {
				case kText, kLabel:
					color = d.theme.muted
				case kField, kArea, kList:
					back, brush = d.theme.field, d.brushes[1]
				}
			}
		}
		_, _, _ = pSetTextColor.Call(wp, color)
		_, _, _ = pSetBkColor.Call(wp, back)
		return brush
	case 0x0014: // WM_ERASEBKGND
		r := rect{0, 0, 10000, 10000}
		_, _, _ = pFillRect.Call(wp, uintptr(unsafe.Pointer(&r)), d.brushes[0])
		return 1
	case wmDrawItem:
		//nolint:govet // Windows' own pointer, good for this call
		it := *(**drawItem)(unsafe.Pointer(&lp))
		for _, c := range d.buttons {
			if c.hwnd == it.Hwnd {
				d.draw(c, it)
			}
		}
		return 1
	}
	r, _, _ := pDefWindowProc.Call(h, uintptr(msg), wp, lp)
	return r
}

func (d *dialog) draw(c *control, it *drawItem) {
	fill, line, ink := d.theme.surface, d.theme.line, d.theme.ink
	off := it.State&0x4 != 0
	if c.primary && !off {
		fill, line, ink = d.theme.accent, d.theme.accent, d.theme.onAccent
	} else if off {
		ink = d.theme.muted
	}
	bf, _, _ := pSolidBrush.Call(fill)
	bl, _, _ := pSolidBrush.Call(line)
	r := it.Rect
	_, _, _ = pFillRect.Call(it.DC, uintptr(unsafe.Pointer(&r)), bf)
	_, _, _ = pFrameRect.Call(it.DC, uintptr(unsafe.Pointer(&r)), bl)
	_, _, _ = pDeleteObject.Call(bf)
	_, _, _ = pDeleteObject.Call(bl)
	_, _, _ = pSetBkMode.Call(it.DC, 1)
	_, _, _ = pSetTextColor.Call(it.DC, ink)
	old, _, _ := pSelectObject.Call(it.DC, d.fonts[kButton])
	_, _, _ = pDrawText.Call(it.DC, ptr(w16(c.text)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), dtCenter|dtMiddle|dtSingle|dtNoPrefix)
	_, _, _ = pSelectObject.Call(it.DC, old)
	if it.State&0x10 != 0 {
		in := d.px(3)
		r = rect{r.L + in, r.T + in, r.R - in, r.B - in}
		_, _, _ = pDrawFocusRect.Call(it.DC, uintptr(unsafe.Pointer(&r)))
	}
}

// copyText puts s on the clipboard, and asks Windows to keep it out of the
// clipboard history and the cloud.
func (d *dialog) copyText(s string) {
	if ok, _, _ := pOpenClipboard.Call(d.hwnd); ok == 0 {
		return
	}
	defer pCloseClipboard.Call()
	_, _, _ = pEmptyClipboard.Call()
	put := func(format uintptr, data []byte) {
		m, _, _ := pGlobalAlloc.Call(2, uintptr(len(data)))
		if m == 0 {
			return
		}
		p, _, _ := pGlobalLock.Call(m)
		if p != 0 {
			copy(unsafe.Slice(*(**byte)(unsafe.Pointer(&p)), len(data)), data)
			_, _, _ = pGlobalUnlock.Call(m)
			_, _, _ = pSetClipboard.Call(format, m)
		}
	}
	u, _ := windows.UTF16FromString(s)
	put(13, unsafe.Slice((*byte)(unsafe.Pointer(&u[0])), len(u)*2))
	clear(u)
	for _, name := range []string{"ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"} {
		f, _, _ := pRegisterFormat.Call(ptr(w16(name)))
		put(f, make([]byte, 4))
	}
}
