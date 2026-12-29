//go:build windows

package prompt

import (
	"context"
	"errors"
	"runtime"
	"slices"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	port "github.com/dlebee/credential-vault/core/ports/prompt"
)

// A small window toolkit: a column of texts and fields with a row of buttons,
// made of Windows' own controls so screen readers and keyboards work.

var (
	user32  = windows.NewLazySystemDLL("user32.dll")
	gdi32   = windows.NewLazySystemDLL("gdi32.dll")
	dwm     = windows.NewLazySystemDLL("dwmapi.dll")
	kernel  = windows.NewLazySystemDLL("kernel32.dll")
	uxtheme = windows.NewLazySystemDLL("uxtheme.dll")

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
	pAdjustRect      = user32.NewProc("AdjustWindowRectExForDpi")
	pDpiSystem       = user32.NewProc("GetDpiForSystem")
	pThreadDpi       = user32.NewProc("SetThreadDpiAwarenessContext")
	pMonitorFrom     = user32.NewProc("MonitorFromWindow")
	pMonitorInfo     = user32.NewProc("GetMonitorInfoW")
	pAffinity        = user32.NewProc("SetWindowDisplayAffinity")
	pLoadIcon        = user32.NewProc("LoadIconW")
	pLoadCursor      = user32.NewProc("LoadCursorW")
	pForeground      = user32.NewProc("GetForegroundWindow")
	pOpenClipboard   = user32.NewProc("OpenClipboard")
	pEmptyClipboard  = user32.NewProc("EmptyClipboard")
	pSetClipboard    = user32.NewProc("SetClipboardData")
	pGetClipboard    = user32.NewProc("GetClipboardData")
	pSetWindowLong   = user32.NewProc("SetWindowLongPtrW")
	pCallWindowProc  = user32.NewProc("CallWindowProcW")
	pCloseClipboard  = user32.NewProc("CloseClipboard")
	pRegisterFormat  = user32.NewProc("RegisterClipboardFormatW")
	pGlobalAlloc     = kernel.NewProc("GlobalAlloc")
	pGlobalLock      = kernel.NewProc("GlobalLock")
	pGlobalUnlock    = kernel.NewProc("GlobalUnlock")
	pGlobalSize      = kernel.NewProc("GlobalSize")
	pModule          = kernel.NewProc("GetModuleHandleW")
	pCreateFont      = gdi32.NewProc("CreateFontW")
	pSelectObject    = gdi32.NewProc("SelectObject")
	pDeleteObject    = gdi32.NewProc("DeleteObject")
	pSolidBrush      = gdi32.NewProc("CreateSolidBrush")
	pSetTextColor    = gdi32.NewProc("SetTextColor")
	pSetBkColor      = gdi32.NewProc("SetBkColor")
	pSetPixels       = gdi32.NewProc("SetDIBitsToDevice")
	pSetBkMode       = gdi32.NewProc("SetBkMode")
	pDwmAttribute    = dwm.NewProc("DwmSetWindowAttribute")
	pSetTheme        = uxtheme.NewProc("SetWindowTheme")
)

const (
	wmDestroy    = 0x0002
	wmClose      = 0x0010
	wmDrawItem   = 0x002B
	wmSetFont    = 0x0030
	wmNotify     = 0x004E
	wmCommand    = 0x0111
	wmColorEdit  = 0x0133
	wmColorBtn   = 0x0135
	wmColorStat  = 0x0138
	wmApp        = 0x8000
	wmCancelled  = wmApp + 1
	wmRun        = wmApp + 2
	emLimitText  = 0x00C5
	emReplaceSel = 0x00C2
	wmPaste      = 0x0302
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
	exNoActivate = 0x08000000
	esPassword   = 0x0020
	esMultiline  = 0x0004
	esReadOnly   = 0x0800
	esAutoH      = 0x0080
	esAutoV      = 0x0040
	esWantReturn = 0x1000
	ssNoPrefix   = 0x0080
	ssOwnerDraw  = 0x000D
	esCenter     = 0x0001
	bsOwnerDraw  = 0x000B
	bsCheckbox   = 0x0003
	bsMultiline  = 0x2000
	dtCalc       = 0x0400
	dtWrap       = 0x0010
	dtNoPrefix   = 0x0800
	dtCenter     = 0x0001
	dtMiddle     = 0x0004
	dtRight      = 0x0002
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

// customDraw is NMCUSTOMDRAW.
type customDraw struct {
	From struct {
		Hwnd, ID uintptr
		Code     int32
	}
	Stage uint32
	DC    uintptr
	Rect  rect
	Item  uintptr
	State uint32
	Data  uintptr
}

type monitorInfo struct {
	Size          uint32
	Monitor, Work rect
	Flags         uint32
}

// theme is the colour tokens of ui/src/tokens.css.
type theme struct {
	surface, raised, input, code, line, strong, ink, muted, accent, onAccent, focus, warning, warnSoft, warnLine rgb
}

var (
	darkTheme = theme{0x171a1f, 0x21262e, 0x12151a, 0x0e1114, 0x2c333c, 0x4a5462, 0xeef2f0, 0x9aa5ae, 0x5cd699, 0x0b1f15,
		0x6be6a8, 0xf2b84b, 0x2a2112, 0x6b5124}
	lightTheme = theme{0xffffff, 0xeef2f0, 0xffffff, 0xeef2f0, 0xd9dfdc, 0x8f9a95, 0x111418, 0x4f5a63, 0x1f7a52, 0xffffff,
		0x1f7a52, 0x8a5a00, 0xfbf0d9, 0xe6c98f}
)

type kind int

const (
	kApp kind = iota // the app's name, over the heading
	kHeading
	kSub    // under the heading
	kText   // muted
	kStrong // ink
	kSmall
	kAccent
	kNotice // a warning, in a box
	kLabel
	kField
	kArea
	kList
	kCode // one line to select, in a box
	kWords
	kCheck
	kButton
	kDrawn // who draws this window, beside the buttons
)

// look is how a button looks: ThemeButton in apps/macos/native/prompt.
type look int

const (
	quiet look = iota
	secondary
	primary
)

type control struct {
	kind   kind
	text   string
	words  []string // kWords
	lines  int      // kArea, kList
	column int      // 1 or 2: beside each other
	secret bool     // kField: dots
	look   look
	off    bool
	click  func()
	hwnd   uintptr
	id     uintptr
	box    rect // drawn around it by the window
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
	icon     []byte // PNG
	beside   bool   // shown with a Windows prompt: it takes no keyboard and stays next to it
	brushes  map[rgb]uintptr
	width    int32 // as at 96 dots per inch
	size     rect
	drawn    string
	lock     rect  // where the lock is
	ruler    int32 // where the line over the buttons is
	art      *picture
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
	// onThread lets tests set up a window's thread; nil in the app.
	onThread func()
)

func w16(s string) *uint16  { p, _ := windows.UTF16PtrFromString(s); return p }
func ptr(p *uint16) uintptr { return uintptr(unsafe.Pointer(p)) }

func (d *dialog) add(c *control) *control { d.items = append(d.items, c); return c }

func (d *dialog) button(text string, l look, click func()) *control {
	c := &control{kind: kButton, text: text, look: l, click: click}
	d.buttons = append(d.buttons, c)
	return c
}

// all is every control.
func (d *dialog) all() []*control { return slices.Concat(d.items, d.buttons) }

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
	if !d.beside {
		oneAtATime.Lock()
		defer oneAtATime.Unlock()
	}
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
	if onThread != nil {
		onThread()
	}
	inst, _, _ := pModule.Call(0)
	classOnce.Do(func() {
		cur, _, _ := pLoadCursor.Call(0, 32512)
		ico, _, _ := pLoadIcon.Call(inst, 3) // apps/windows/build puts it there
		c := wndClass{Icon: ico, Proc: syscall.NewCallback(wndProc), Instance: inst, Cursor: cur, Name: className}
		c.Size = uint32(unsafe.Sizeof(c))
		_, _, _ = pRegisterClass.Call(uintptr(unsafe.Pointer(&c)))
	})
	dpi, _, _ := pDpiSystem.Call()
	d.dpi = max(int32(dpi), 96)
	d.theme = lightTheme
	if d.dark {
		d.theme = darkTheme
	}
	d.brushes = map[rgb]uintptr{}
	font := func(size float64, weight uintptr, face string) uintptr {
		px := int32(size*float64(d.dpi)/96 + 0.5)
		f, _, _ := pCreateFont.Call(uintptr(-px), 0, 0, 0, weight, 0, 0, 0, 1, 0, 0, 5, 0, ptr(w16(face)))
		return f
	}
	// The sizes of the Mac's windows, in the font the app's pages have here.
	sans := func(size float64) uintptr { return font(size, 400, "Segoe UI") }
	mono := func(size float64) uintptr { return font(size, 400, "Consolas") }
	d.fonts = map[kind]uintptr{kApp: sans(12), kHeading: sans(18), kSub: sans(12.5), kText: sans(13.5), kStrong: sans(13.5),
		kSmall: sans(12.5), kAccent: sans(12.5), kNotice: sans(12.5), kLabel: sans(11.5), kField: mono(15), kArea: mono(15),
		kList: mono(12.5), kCode: mono(13), kWords: mono(15), kCheck: sans(13), kButton: sans(13), kDrawn: sans(11.5)}
	defer func() {
		for _, o := range d.fonts {
			_, _, _ = pDeleteObject.Call(o)
		}
		for _, o := range d.brushes {
			_, _, _ = pDeleteObject.Call(o)
		}
	}()

	const style = wsPopup | wsCaption | wsSysMenu | wsClip
	ex := uintptr(exTopmost)
	if d.beside {
		ex |= exNoActivate
	}
	w := d.px(d.width)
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
	for attr, c := range map[uintptr]rgb{35: d.theme.surface, 36: d.theme.muted} { // the title bar; Windows 10 keeps its own
		v := uint32(c.ref())
		_, _, _ = pDwmAttribute.Call(h, attr, uintptr(unsafe.Pointer(&v)), 4)
	}
	if probe == nil && !TestBuild {
		// Screen sharing and screenshot programs see nothing here.
		_, _, _ = pAffinity.Call(h, hideCapture)
	}
	height := d.layout(inst, w)
	d.size = rect{0, 0, w, height}
	d.paint()

	r := rect{0, 0, w, height}
	_, _, _ = pAdjustRect.Call(uintptr(unsafe.Pointer(&r)), style, 0, ex, uintptr(d.dpi))
	fg, _, _ := pForeground.Call()
	mon, _, _ := pMonitorFrom.Call(fg, 1)
	mi := monitorInfo{}
	mi.Size = uint32(unsafe.Sizeof(mi))
	_, _, _ = pMonitorInfo.Call(mon, uintptr(unsafe.Pointer(&mi)))
	ww, wh := r.R-r.L, r.B-r.T
	x, y := (mi.Work.L+mi.Work.R-ww)/2, (mi.Work.T+mi.Work.B-wh)/2
	var pid uint32
	_, _, _ = user32.NewProc("GetWindowThreadProcessId").Call(fg, uintptr(unsafe.Pointer(&pid)))
	if pid == windows.GetCurrentProcessId() { // over the app's own window
		var f rect
		_, _, _ = user32.NewProc("GetWindowRect").Call(fg, uintptr(unsafe.Pointer(&f)))
		x = max(mi.Work.L, min((f.L+f.R-ww)/2, mi.Work.R-ww))
		y = min((f.T+f.B-wh)/2, mi.Work.B-wh)
	}
	show := uintptr(5)
	if d.beside {
		y, show = mi.Work.T+d.px(24), 0 // follow shows it
	}
	if probe != nil {
		x, y, show = -20000, 0, 4 // off the screen, without taking the keyboard
	}
	_, _, _ = user32.NewProc("SetWindowPos").Call(h, 0, uintptr(x), uintptr(max(y, mi.Work.T)), uintptr(ww), uintptr(wh), 0x14)
	_, _, _ = pShowWindow.Call(h, show)
	_, _, _ = user32.NewProc("RedrawWindow").Call(h, 0, 0, 0x185) // all of it, now
	if probe == nil && !d.beside {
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
	} else if d.beside {
		go follow(h, stop)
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

// follow shows the window h against Windows' own prompt and keeps it there.
// With no such prompt after a second (a simulated key has none) it shows h
// where it is.
func follow(h uintptr, stop <-chan struct{}) {
	runtime.LockOSThread() // for the pixels below; the thread is not used again
	_, _, _ = pThreadDpi.Call(^uintptr(3))
	const noSize, noActivate, showIt = 0x1, 0x10, 0x40
	place := user32.NewProc("SetWindowPos")
	bounds := user32.NewProc("GetWindowRect")
	var last rect
	shown := false
	for start := time.Now(); ; {
		select {
		case <-stop:
			return
		case <-time.After(50 * time.Millisecond):
		}
		theirs, _, _ := user32.NewProc("FindWindowW").Call(ptr(w16("Credential Dialog Xaml Host")), 0)
		if v, _, _ := user32.NewProc("IsWindowVisible").Call(theirs); theirs == 0 || v == 0 {
			if !shown && time.Since(start) > time.Second {
				shown = true
				_, _, _ = place.Call(h, ^uintptr(0), 0, 0, 0, 0, 0x2|noSize|noActivate|showIt)
			}
			continue
		}
		var t, o rect
		_, _, _ = bounds.Call(theirs, uintptr(unsafe.Pointer(&t)))
		_, _, _ = bounds.Call(h, uintptr(unsafe.Pointer(&o)))
		if t.R <= t.L {
			continue
		}
		mon, _, _ := pMonitorFrom.Call(theirs, 2)
		mi := monitorInfo{}
		mi.Size = uint32(unsafe.Sizeof(mi))
		_, _, _ = pMonitorInfo.Call(mon, uintptr(unsafe.Pointer(&mi)))
		if t.R-t.L >= mi.Work.R-mi.Work.L {
			// It starts as big as the screen, then shrinks to what it shows, in
			// the middle of the window it is for.
			owner, _, _ := user32.NewProc("GetWindow").Call(theirs, 4)
			var f rect
			if ok, _, _ := bounds.Call(owner, uintptr(unsafe.Pointer(&f))); ok == 0 || f.R <= f.L {
				if time.Since(start) < time.Second {
					continue
				}
				f = mi.Work
			}
			dpi, _, _ := user32.NewProc("GetDpiForWindow").Call(theirs)
			w, h := 456*int32(dpi)/96, 304*int32(dpi)/96
			x, y := (f.L+f.R-w)/2, (f.T+f.B-h)/2
			t = rect{x, y, x + w, y + h}
		}
		if t == last {
			continue
		}
		last, shown = t, true
		x, y := besides(t, o, mi.Work)
		_, _, _ = place.Call(h, ^uintptr(0), uintptr(x), uintptr(y), 0, 0, noSize|noActivate|showIt)
	}
}

// besides places a window the size of own against theirs without covering it:
// above, else below, else at the side with more room.
func besides(theirs, own, work rect) (x, y int32) {
	const gap = 8
	w, h := own.R-own.L, own.B-own.T
	x = max(work.L, min((theirs.L+theirs.R-w)/2, work.R-w))
	switch {
	case theirs.T-gap-h >= work.T:
		return x, theirs.T - gap - h
	case theirs.B+gap+h <= work.B:
		return x, theirs.B + gap
	}
	y = max(work.T, min(theirs.T, work.B-h))
	if theirs.L-work.L > work.R-theirs.R {
		return max(work.L, theirs.L-gap-w), y
	}
	return min(work.R-w, theirs.R+gap), y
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

func (d *dialog) textWidth(text string, f uintptr) int32 {
	dc, _, _ := pGetDC.Call(d.hwnd)
	defer pReleaseDC.Call(d.hwnd, dc)
	old, _, _ := pSelectObject.Call(dc, f)
	r := rect{}
	_, _, _ = pDrawText.Call(dc, ptr(w16(text)), ^uintptr(0), uintptr(unsafe.Pointer(&r)), dtCalc|dtSingle|dtNoPrefix)
	_, _, _ = pSelectObject.Call(dc, old)
	return r.R
}

func (d *dialog) buttonWidth(c *control) int32 {
	return max(d.textWidth(c.text, d.fonts[kButton])+d.px(24), d.px(72))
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

const (
	pad         = 24
	iconSize    = 44
	fieldHeight = 36
	rowHeight   = 28 // a button
)

// layout makes the controls and returns the height of the window's inside.
// The measures are the Mac's (ThemeSheet in apps/macos/native/prompt).
func (d *dialog) layout(inst uintptr, w int32) int32 {
	id, left, y := 100, d.px(pad), d.px(pad)
	inner := w - 2*left
	static := func(c *control, x, w int32) {
		id++
		h := d.measure(c.text, d.fonts[c.kind], w)
		d.child(c, "STATIC", 0, ssNoPrefix, x, y, w, h, id, inst)
		y += h
	}
	button := func(c *control, x int32) {
		id++
		d.child(c, "BUTTON", 0, wsTabStop|bsOwnerDraw, x, y, d.buttonWidth(c), d.px(rowHeight), id, inst)
	}
	// edit puts a text field in a box of height h.
	edit := func(c *control, x, w, h, inset int32, style uintptr) {
		id++
		c.box = rect{x, y, x + w, y + h}
		d.child(c, "EDIT", 0, style, x+d.px(12), y+inset, w-d.px(12)-d.px(4), h-2*inset, id, inst)
		_, _, _ = pSendMessage.Call(c.hwnd, emLimitText, maxTyped, 0)
		if d.dark {
			_, _, _ = pSetTheme.Call(c.hwnd, ptr(w16("DarkMode_Explorer")), 0) // its scroll bar
		}
		y += h
	}
	top, head := y, true
	for _, c := range d.items {
		if c.kind > kSub && head { // below the icon and what is beside it
			head = false
			y = max(y, top+d.px(iconSize)) + d.px(16)
		}
		x, wide := left, inner
		if c.column > 0 {
			wide = (inner - d.px(16)) / 2
			if c.kind == kLabel && c.column == 1 {
				top = y
			} else if c.kind == kLabel {
				y = top
			}
			x += int32(c.column-1) * (wide + d.px(16))
		}
		line := d.measure("0", d.fonts[c.kind], wide)
		switch c.kind {
		case kApp, kHeading, kSub:
			beside := d.px(iconSize + 14)
			static(c, left+beside, inner-beside)
			y += d.px(1)
		case kText, kStrong, kSmall, kAccent, kLabel:
			static(c, x, wide)
			y += d.px(map[kind]int32{kLabel: 6, kAccent: 8, kText: 14}[c.kind])
			if c.kind == kStrong || c.kind == kSmall {
				y += d.px(12)
			}
		case kNotice:
			start := y
			y += d.px(7)
			static(c, x+d.px(12), wide-d.px(24))
			y += d.px(7)
			c.box = rect{x, start, x + wide, y}
			y += d.px(12)
		case kField:
			style := uintptr(wsTabStop | esAutoH)
			if c.secret {
				style |= esPassword
			}
			edit(c, x, wide, d.px(fieldHeight), (d.px(fieldHeight)-line)/2, style)
			if c.secret {
				keepLines(c.hwnd)
			}
			y += d.px(12)
		case kCode:
			edit(c, x, wide, d.px(44), (d.px(44)-line)/2, wsTabStop|esAutoH|esReadOnly|esCenter)
			y += d.px(12)
		case kArea, kList:
			h, style := line*int32(c.lines), uintptr(wsTabStop|esMultiline|esAutoV)
			if c.kind == kList {
				style |= esReadOnly
				if d.measure(c.text, d.fonts[c.kind], wide-d.px(20)) > h {
					style |= wsVScroll
				}
			}
			edit(c, x, wide, h+d.px(16), d.px(8), style)
			y += d.px(12)
		case kWords:
			id++
			h := d.px(112)
			c.box = rect{x, y, x + wide, y + h}
			d.child(c, "STATIC", 0, ssOwnerDraw, x+d.px(12), y+d.px(12), wide-d.px(24), h-d.px(24), id, inst)
			y += h + d.px(12)
		case kButton:
			button(c, x)
			y += d.px(rowHeight + 10)
		case kCheck:
			id++
			h := max(d.measure(c.text, d.fonts[kCheck], wide-d.px(24)), d.px(22))
			d.child(c, "BUTTON", 0, wsTabStop|bsCheckbox|bsMultiline, x, y, wide, h, id, inst)
			y += h + d.px(4)
		}
		if d.firstRow == nil && (c.kind == kField || c.kind == kArea) {
			d.firstRow = c
		}
	}
	y += d.px(8)
	d.ruler = y
	y += d.px(1 + 14)
	x := w - left
	for _, c := range d.buttons {
		x -= d.buttonWidth(c)
	}
	x -= d.px(8) * int32(max(len(d.buttons)-1, 0))
	// Who draws this, beside the buttons.
	note, room := &control{kind: kDrawn, text: d.drawn}, x-d.px(12)-left-d.px(19)
	h := d.measure(note.text, d.fonts[kDrawn], room)
	row := max(h, d.px(rowHeight))
	d.lock = rect{left - d.px(1), y + (row-d.px(16))/2, 0, 0}
	start := y
	y += (row - h) / 2
	static(note, left+d.px(19), room)
	d.items = append(d.items, note)
	y = start + (row-d.px(rowHeight))/2
	for _, c := range d.buttons {
		button(c, x)
		x += d.buttonWidth(c) + d.px(8)
	}
	if d.firstRow == nil {
		d.firstRow = d.cancel // Enter must not approve by accident
	}
	return start + row + d.px(16)
}

func (d *dialog) enable(c *control, on bool) {
	v := uintptr(0)
	if on {
		v = 1
	}
	_, _, _ = pEnableWindow.Call(c.hwnd, v)
	_, _, _ = pInvalidate.Call(c.hwnd, 0, 1)
}

func (d *dialog) focus(c *control) { _, _, _ = pSetFocus.Call(c.hwnd) }
func (d *dialog) hide(c *control)  { _, _, _ = pShowWindow.Call(c.hwnd, 0) }

func (d *dialog) setText(c *control, s string) {
	c.text = s
	_, _, _ = pSetWindowText.Call(c.hwnd, ptr(w16(s)))
	_, _, _ = pInvalidate.Call(c.hwnd, 0, 1)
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
		if c.look == primary {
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
			for _, c := range d.all() {
				if c.kind == kButton && c.hwnd == focus {
					d.press(c)
					return 0
				}
			}
			if c := d.primary(); c != nil {
				d.press(c)
			}
			return 0
		case code == 0x100 || code == 0x200: // a field got or lost the keyboard
			d.paint()
			_, _, _ = pInvalidate.Call(h, 0, 1)
			return 0
		case code == 0:
			for _, c := range d.all() {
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
		ink, back := d.theme.ink, d.theme.surface
		for _, c := range d.items {
			if c.hwnd == lp {
				ink, back = d.colors(c)
			}
		}
		_, _, _ = pSetTextColor.Call(wp, ink.ref())
		_, _, _ = pSetBkColor.Call(wp, back.ref())
		return d.brush(back)
	case 0x0014: // WM_ERASEBKGND
		d.art.show(wp, 0, 0)
		return 1
	case wmNotify:
		//nolint:govet // Windows' own pointer, good for this call
		n := *(**customDraw)(unsafe.Pointer(&lp))
		const drawing, beforePaint, allDone = -12, 1, 4
		for _, c := range d.items {
			if c.kind == kCheck && c.hwnd == n.From.Hwnd && n.From.Code == drawing && n.Stage == beforePaint {
				d.drawCheck(c, n)
				return allDone
			}
		}
	case wmDrawItem:
		//nolint:govet // Windows' own pointer, good for this call
		it := *(**drawItem)(unsafe.Pointer(&lp))
		for _, c := range d.all() {
			if c.hwnd == it.Hwnd && c.kind == kWords {
				d.drawWords(c, it)
			} else if c.hwnd == it.Hwnd {
				d.drawButton(c, it)
			}
		}
		return 1
	}
	r, _, _ := pDefWindowProc.Call(h, uintptr(msg), wp, lp)
	return r
}

// keepLines makes a field of one line take a paste of several, such as a
// private key. Windows' own cuts it at the first line end that has a carriage
// return.
func keepLines(h uintptr) {
	was, _, _ := pSetWindowLong.Call(h, ^uintptr(3), pasteProc) // GWLP_WNDPROC, -4
	if was != 0 {
		editProc.Store(was)
	}
}

// editProc is Windows' own procedure for text fields, the same for all.
var editProc atomic.Uintptr

var pasteProc = syscall.NewCallback(func(h, msg, wp, lp uintptr) uintptr {
	if uint32(msg) == wmPaste {
		if text := pastedLines(h); text != nil {
			_, _, _ = pSendMessage.Call(h, emReplaceSel, 0, uintptr(unsafe.Pointer(&text[0])))
			clear(text)
			return 0
		}
	}
	r, _, _ := pCallWindowProc.Call(editProc.Load(), h, msg, wp, lp)
	return r
})

// pastedLines is the clipboard's text without carriage returns when it has
// more than one line, or nil.
func pastedLines(h uintptr) []uint16 {
	if ok, _, _ := pOpenClipboard.Call(h); ok == 0 {
		return nil
	}
	defer pCloseClipboard.Call()
	m, _, _ := pGetClipboard.Call(13)
	if m == 0 {
		return nil
	}
	p, _, _ := pGlobalLock.Call(m)
	if p == 0 {
		return nil
	}
	defer pGlobalUnlock.Call(m)
	size, _, _ := pGlobalSize.Call(m)
	all := unsafe.Slice(*(**uint16)(unsafe.Pointer(&p)), size/2)
	if end := slices.Index(all, 0); end >= 0 {
		all = all[:end]
	}
	for len(all) > 0 && (all[len(all)-1] == '\r' || all[len(all)-1] == '\n') {
		all = all[:len(all)-1]
	}
	if len(all) > maxTyped || !slices.Contains(all, '\r') {
		return nil
	}
	out := make([]uint16, 0, len(all)+1)
	for i, c := range all {
		if c != '\r' {
			out = append(out, c)
		} else if i+1 < len(all) && all[i+1] != '\n' {
			out = append(out, '\n')
		}
	}
	return append(out, 0)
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
