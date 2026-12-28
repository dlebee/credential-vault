//go:build windows

package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"image/color"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/apps/windows/icon"
	"github.com/dlebee/credential-vault/apps/windows/install"
	"github.com/dlebee/credential-vault/apps/windows/loginbox"
)

const (
	mainName  = "main"
	buddyName = "buddy"
)

// noTransport takes the place of Wails' own runtime transport. Pages have raw
// messages only: no calls, no Wails events, no window or dialog API.
type noTransport struct{}

func (noTransport) Start(context.Context, *application.MessageProcessor) error { return nil }
func (noTransport) JSClient() []byte                                           { return nil }
func (noTransport) Stop() error                                                { return nil }
func (noTransport) DispatchWailsEvent(*application.CustomEvent)                {}

type ui struct {
	setup
	hidden  bool
	darkNow atomic.Bool
	mainHwd atomic.Uintptr
	pages   pages
	order   inOrder
	app     *application.App
	win     *application.WebviewWindow
	buddy   *application.WebviewWindow
	tray    *application.SystemTray

	// The buddy's place; only touched on the windows' thread.
	spot  *spot // where it was left; nil is the default
	pillX int   // how far its pill is from its window's left
	pillW int   // how wide the pill is
	keep  *time.Timer

	lateMu sync.Mutex
	late   []func() // until both windows are there; then nil
	up     int

	mu       sync.Mutex
	service  *host.Window // nil while there is none
	state    host.State
	said     setupState
	noted    string // what the last button came to, shown until the next one
	setting  bool   // install is running
	quitting bool
	icon     string
	buddyOn  int // -1 not decided yet
	login    *bool
	trayOn   *bool
}

// onMain runs f on the windows' thread, in order. Wails breaks when a window is
// touched while its web view is being made, so f waits until both are.
func (u *ui) onMain(f func()) {
	u.lateMu.Lock()
	defer u.lateMu.Unlock()
	if u.up < 2 {
		u.late = append(u.late, f)
		return
	}
	application.InvokeAsync(f)
}

// made is called when a window has shown its first page.
func (u *ui) made() {
	u.lateMu.Lock()
	defer u.lateMu.Unlock()
	if u.up++; u.up == 2 {
		for _, f := range u.late {
			application.InvokeAsync(f)
		}
		u.late = nil
	}
}

func (u *ui) owner() windows.HWND { return windows.HWND(u.mainHwd.Load()) }

func (u *ui) run(s setup) error {
	u.setup, u.buddyOn = s, -1
	u.spot = loadSpot(s.profile)
	u.darkNow.Store(true)
	u.pages.uiDir = filepath.Join(s.dir, "ui")
	u.pages.setup.Store(true)
	u.said = setupState{Title: "Credential Vault", Text: "Opening your vaults…"}
	u.app = application.New(application.Options{
		Name: "Credential Vault",
		Assets: application.AssetOptions{Handler: &u.pages, DisableLogging: true,
			Middleware: func(http.Handler) http.Handler { return &u.pages }},
		Transport:         noTransport{},
		RawMessageHandler: u.message,
		OnShutdown:        u.goodbye,
		ErrorHandler:      func(err error) { log.Printf("window: %v", err) },
		SingleInstance: &application.SingleInstanceOptions{UniqueID: s.layout.Service + "-window",
			OnSecondInstanceLaunch: func(application.SecondInstanceData) { u.openMain() }},
		Windows: application.WindowsOptions{
			DisableQuitOnLastWindowClosed: true, WebviewUserDataPath: s.profile,
			// The pages come from this program. Nothing they could name is
			// reachable: every other address fails before the network.
			AdditionalBrowserArgs: append([]string{`--host-resolver-rules="MAP * ~NOTFOUND , EXCLUDE wails.localhost"`,
				"--no-proxy-server", "--disable-background-networking", "--disable-component-update"}, s.browser...),
			WndProcInterceptor: u.windowMessage,
		},
	})
	deny := map[application.PermissionType]application.Permission{
		application.PermissionMicrophone: application.PermissionDeny, application.PermissionCamera: application.PermissionDeny}
	u.win = u.app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name: mainName, Title: "Credential Vault", URL: "/", Width: 860, Height: 600, MinWidth: 640, MinHeight: 420,
		Hidden: true, Permissions: deny, DefaultContextMenuDisabled: true, BackgroundColour: application.NewRGB(17, 20, 24),
	})
	u.buddy = u.app.Window.NewWithOptions(application.WebviewWindowOptions{
		Name: buddyName, Title: "Vault buddy", URL: "/#/buddy", Width: 68, Height: 120, Frameless: true, DisableResize: true,
		Hidden: true, AlwaysOnTop: true, Permissions: deny, DefaultContextMenuDisabled: true,
		BackgroundType: application.BackgroundTypeTransparent,
		Windows:        application.WindowsWindow{HiddenOnTaskbar: true, DisableFramelessWindowDecorations: true},
	})
	u.win.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) { e.Cancel(); u.win.Hide() })
	u.buddy.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) { e.Cancel(); u.buddy.Hide() })
	for _, w := range []*application.WebviewWindow{u.win, u.buddy} {
		var once sync.Once
		w.OnWindowEvent(events.Windows.WebViewNavigationCompleted, func(*application.WindowEvent) { once.Do(u.made) })
	}
	u.tray = u.app.SystemTray.New()
	u.tray.SetTooltip("Credential Vault")
	u.tray.OnClick(u.openMain)
	u.tray.OnRightClick(u.openMenu)
	u.setIcon("locked")
	u.app.Event.OnApplicationEvent(events.Common.ApplicationStarted, func(*application.ApplicationEvent) {
		u.onMain(func() {
			u.mainHwd.Store(uintptr(u.win.NativeWindow()))
			_, _, _ = procSession.Call(u.mainHwd.Load(), 0) // tell us when the screen locks
		})
		if !u.hidden {
			u.openMain()
		}
		go u.connect()
		go u.keepUp()
	})
	u.app.Event.OnApplicationEvent(events.Common.SystemWillSleep, func(*application.ApplicationEvent) { u.away() })
	return u.app.Run()
}

var procSession = windows.NewLazySystemDLL("wtsapi32.dll").NewProc("WTSRegisterSessionNotification")

func (u *ui) windowMessage(_ uintptr, msg uint32, wp, _ uintptr) (uintptr, bool) {
	const sessionChange, sessionLock = 0x2B1, 7
	if msg == sessionChange && wp == sessionLock {
		u.away()
	}
	return 0, false
}

// away locks every vault when the person asked for that.
func (u *ui) away() {
	u.mu.Lock()
	on := u.state.Settings.General.LockOnSleep
	u.mu.Unlock()
	if on {
		go u.do(func(ctx context.Context, w *host.Window) error { return w.LockAll(ctx) })
	}
}

// do asks the service for something and draws what changed.
func (u *ui) do(f func(context.Context, *host.Window) error) {
	u.mu.Lock()
	w := u.service
	u.mu.Unlock()
	if w == nil {
		return
	}
	if err := f(context.Background(), w); err != nil {
		log.Printf("service: %v", err)
	}
	u.refresh()
}

// connect keeps a connection to the service for as long as the app runs, and
// shows the setup page while there is none.
func (u *ui) connect() {
	for first := true; ; first = false {
		u.mu.Lock()
		setting := u.setting
		u.mu.Unlock()
		if setting { // the service comes and goes
			time.Sleep(100 * time.Millisecond)
			continue
		}
		w, need := u.reach()
		u.mu.Lock()
		if need.Note == "" {
			need.Note = u.noted
		}
		if u.quitting {
			u.mu.Unlock()
			return
		}
		if w == nil {
			changed := u.said != need
			u.said = need
			u.mu.Unlock()
			if changed || first {
				u.showSetup()
			}
			time.Sleep(time.Second)
			continue
		}
		u.service = w
		u.mu.Unlock()
		if u.pages.setup.Swap(false) {
			u.js(true, "location.reload()")
			u.js(false, "location.reload()")
		}
		u.refresh()
		<-w.Done()
		u.mu.Lock()
		u.service = nil
		u.said = setupState{Title: "Credential Vault", Text: "Opening your vaults again…"}
		u.mu.Unlock()
		// The vaults' program ended: the page's state is gone with it.
		u.pages.setup.Store(true)
		u.js(true, "location.reload()")
		u.js(false, "location.reload()")
	}
}

// reach connects to the service, or says what is missing.
func (u *ui) reach() (*host.Window, setupState) {
	if u.manage {
		if need, ok := u.missing(); !ok {
			return nil, need
		}
		if err := u.layout.Start(); err != nil {
			return nil, trouble(err)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	w, err := host.Open(ctx, u.layout.Pipe, u.check, host.Desktop{Keys: u.keys, Prompts: u.prompts,
		Claude: newClaude(filepath.Join(u.layout.Program, "cv.exe")), AzPath: u.azPath, WranglerEnv: install.SetWrangler, Browser: loginbox.Show, Message: u.toPage})
	if err != nil {
		return nil, trouble(err)
	}
	return w, setupState{}
}

func (u *ui) showSetup() {
	if !u.pages.setup.Swap(true) {
		u.js(true, "location.reload()")
		return // the page asks for its state
	}
	u.mu.Lock()
	b, _ := json.Marshal(u.said)
	u.mu.Unlock()
	u.js(true, "window.cvSetup && window.cvSetup("+string(b)+")")
}

// toPage delivers one message of the bridge to both pages.
func (u *ui) toPage(m []byte) {
	if isReminder(m) {
		u.showBuddy()
	}
	js := "window.cvReceive && " + CVReceiveJS(m)
	u.js(true, js)
	u.js(false, js)
}

func (u *ui) js(inMain bool, js string) {
	u.onMain(func() {
		if inMain {
			u.win.ExecJS(js)
		} else {
			u.buddy.ExecJS(js)
		}
	})
}

// message is the only way in from a page.
func (u *ui) message(win application.Window, msg string, from *application.OriginInfo) {
	if win == nil || from == nil || !fromOurPage(from.Origin) {
		return
	}
	u.order.take(win.Name(), msg, func(m string) { u.deliver(win.Name() == buddyName, m) })
}

func (u *ui) deliver(buddy bool, msg string) {
	if strings.HasPrefix(msg, "{") {
		u.mu.Lock()
		w := u.service
		u.mu.Unlock()
		if w != nil {
			if err := w.Page([]byte(msg)); err != nil {
				log.Printf("page: %v", err)
			}
		}
		return
	}
	if a, ok := webLink(msg); ok {
		if err := shellOpen(a); err != nil {
			log.Printf("open: %v", err)
		}
		return
	}
	if a, ok := strings.CutPrefix(msg, "setup:"); ok && !buddy {
		go u.setupMessage(a)
		return
	}
	cmd, ok := ParseWindowCommand(buddy, msg)
	if !ok {
		return
	}
	a := cmd.Args
	switch cmd.Name {
	case "openMain":
		u.openMain()
	case "hideBuddy":
		u.onMain(func() { u.buddy.Hide() })
	case "moveBuddy":
		u.placeBuddy(func(b box, screens []box) box {
			to := b
			to.X, to.Y = b.X+int(a[0]), b.Y+int(a[1])
			b = buddyDragged(b, to, screens)
			u.leaveBuddy(spot{b.X + u.pillX, b.Y, max(u.pillW, 1)})
			return b
		})
	case "buddySize": // the pill alone: where it belongs
		u.placeBuddy(func(_ box, screens []box) box {
			u.pillX, u.pillW = 0, int(a[0])
			return buddyHome(u.spot, int(a[0]), int(a[1]), screens)
		})
	case "buddyBubble":
		u.placeBuddy(func(b box, screens []box) box {
			pill, side := b.X+u.pillX, "right"
			u.pillX, u.pillW = 0, int(a[2])
			s, ok := screenOf(pill, b.Y, u.pillW, screens)
			if ok && pill+u.pillW/2 > s.X+s.W/2 { // opens toward the middle
				u.pillX, side = int(a[0]-a[2]), "left"
			}
			b.X, b.W, b.H = pill-u.pillX, int(a[0]), int(a[1])
			if ok {
				b = b.within(s)
			}
			u.buddy.ExecJS("window.__cvBuddySide && window.__cvBuddySide('" + side + "')")
			return b
		})
	default: // theme:[system:]light|dark
		dark := strings.HasSuffix(cmd.Name, ":dark")
		u.darkNow.Store(dark)
		v := int32(0)
		if dark {
			v = 1
		}
		_ = windows.DwmSetWindowAttribute(u.owner(), windows.DWMWA_USE_IMMERSIVE_DARK_MODE, unsafe.Pointer(&v), 4)
	}
}

// placeBuddy moves the buddy. f gets where it is and the desktop's screens
// without their taskbars, the main one first.
func (u *ui) placeBuddy(f func(b box, screens []box) box) {
	u.onMain(func() {
		var screens []box
		for _, s := range u.app.Screen.GetAll() {
			a := box{s.WorkArea.X, s.WorkArea.Y, s.WorkArea.Width, s.WorkArea.Height}
			if screens = append(screens, a); s.IsPrimary {
				screens[0], screens[len(screens)-1] = a, screens[0]
			}
		}
		b := u.buddy.Bounds()
		n := f(box{b.X, b.Y, b.Width, b.Height}, screens)
		u.buddy.SetBounds(application.Rect{X: n.X, Y: n.Y, Width: n.W, Height: n.H})
	})
}

// leaveBuddy remembers where the person dragged the buddy.
func (u *ui) leaveBuddy(at spot) {
	u.spot = &at
	if u.keep != nil {
		u.keep.Stop()
	}
	u.keep = time.AfterFunc(300*time.Millisecond, func() { // when the drag rests
		if err := saveSpot(u.profile, at); err != nil {
			log.Printf("buddy: %v", err)
		}
	})
}

func (u *ui) showBuddy() {
	u.placeBuddy(func(b box, screens []box) box {
		if u.pillX != 0 { // its bubble is out
			return b
		}
		return buddyHome(u.spot, b.W, b.H, screens)
	})
	u.onMain(func() { u.buddy.Show() })
}

func (u *ui) openMain() {
	u.onMain(func() {
		u.win.UnMinimise()
		u.win.Show()
		u.win.Focus()
	})
}

func (u *ui) openMenu() {
	u.mu.Lock()
	s := u.state
	there := u.service != nil
	u.mu.Unlock()
	m := application.NewMenu()
	model := BuildMenu(s.Vaults, time.Now(), true)
	if there && len(model.Vaults) > 0 {
		m.Add(model.CountLine).SetEnabled(false)
		for _, v := range model.Vaults {
			verb, act := "Unlock ", (*host.Window).Unlock
			if v.Action == actionLock {
				verb, act = "Lock ", (*host.Window).Lock
			}
			m.Add(strings.ReplaceAll(verb+v.Title, "&", "&&")).OnClick(func(*application.Context) {
				go u.do(func(ctx context.Context, w *host.Window) error { return act(w, ctx, v.Name) })
			})
		}
		m.AddSeparator()
		if model.AnyOpen {
			m.Add("Lock all").OnClick(func(*application.Context) {
				go u.do(func(ctx context.Context, w *host.Window) error { return w.LockAll(ctx) })
			})
		}
	}
	m.Add("Open Credential Vault").OnClick(func(*application.Context) { u.openMain() })
	if there && CanShowBuddy(s.SetupDone, len(s.Vaults), s.Settings.Buddy.Show) {
		m.Add("Show vault buddy").OnClick(func(*application.Context) { u.showBuddy() })
	}
	if there {
		m.Add("Settings").OnClick(func(*application.Context) { u.js(true, "location.hash='#/DSettings'"); u.openMain() })
	}
	m.AddSeparator()
	m.Add("Quit and lock all").OnClick(func(*application.Context) { u.app.Quit() })
	u.tray.SetMenu(m)
	u.tray.OpenMenu()
}

// goodbye runs once when the app quits: every vault locks now.
func (u *ui) goodbye() {
	u.mu.Lock()
	w := u.service
	u.quitting = true
	u.mu.Unlock()
	if w != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := w.Quit(ctx); err != nil {
			log.Printf("quit: %v", err)
		}
		w.Close()
	}
}

func (u *ui) keepUp() {
	for range time.Tick(2 * time.Second) {
		u.refresh()
	}
}

// refresh reads the vaults' state and draws the tray, the buddy and the rest.
func (u *ui) refresh() {
	u.mu.Lock()
	w := u.service
	u.mu.Unlock()
	if w == nil {
		u.setIcon("locked")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	s, err := w.State(ctx)
	if err != nil {
		return
	}
	model := BuildMenu(s.Vaults, time.Now(), true)
	u.setIcon(model.Icon)
	g := s.Settings.General
	show := 0
	if WantBuddy(s.SetupDone, len(s.Vaults), s.Settings.Buddy.Show, model.AnyOpen) {
		show = 1
	}
	u.mu.Lock()
	u.state = s
	buddy := show != u.buddyOn // closing it by hand sticks until this changes
	login := u.login == nil || *u.login != g.StartAtLogin
	tray := u.trayOn == nil || *u.trayOn != g.MenuBar
	u.buddyOn, u.login, u.trayOn = show, &g.StartAtLogin, &g.MenuBar
	u.mu.Unlock()
	if buddy && show == 1 {
		u.showBuddy()
	} else if buddy {
		u.onMain(func() { u.buddy.Hide() })
	}
	if tray {
		u.onMain(func() {
			if g.MenuBar {
				u.tray.Show()
			} else {
				u.tray.Hide()
			}
		})
	}
	if login && u.manage {
		if err := u.startAtSignIn(g.StartAtLogin); err != nil {
			log.Printf("start at sign-in: %v", err)
		}
	}
}

func (u *ui) setIcon(name string) {
	u.mu.Lock()
	same := u.icon == name
	u.icon = name
	u.mu.Unlock()
	if !same {
		u.tray.SetIcon(icon.PNG(name, color.RGBA{0, 0, 0, 255}, 32))
		u.tray.SetDarkModeIcon(icon.PNG(name, color.RGBA{255, 255, 255, 255}, 32))
	}
}

func (u *ui) startAtSignIn(on bool) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Microsoft\Windows\CurrentVersion\Run`, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if on {
		return k.SetStringValue(u.layout.Service, `"`+filepath.Join(u.layout.Program, "Credential Vault.exe")+`" `+hiddenArg)
	}
	if err := k.DeleteValue(u.layout.Service); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return err
	}
	return nil
}

// setupState is what the setup page shows (setup/setup.js).
type setupState struct {
	Title  string `json:"title"`
	Text   string `json:"text"`
	Note   string `json:"note,omitempty"`
	Action string `json:"action,omitempty"`
	Button string `json:"button,omitempty"`
}

func trouble(err error) setupState {
	return setupState{Title: "Your vaults did not open", Text: "Credential Vault tries again every second. If this stays, repair it: your vaults are kept.",
		Note: err.Error(), Action: "install", Button: "Repair…"}
}

// missing looks at the PC before the vaults are used, every time.
func (u *ui) missing() (setupState, bool) {
	s := u.layout.Check()
	switch {
	case s.Installed && !s.Hypervise && s.Restarted:
		return setupState{Title: "Windows cannot run your vaults", Action: "install", Button: "Repair…",
			Text: "Every vault is a small virtual machine, and Windows did not start that part.\nCheck that virtualization (Intel VT-x or AMD SVM) is on in your PC's firmware settings. If it is, press Repair: it turns the Windows part on again. Your vaults are kept."}, false
	case s.Installed && !s.Hypervise:
		return setupState{Title: "Restart Windows", Action: "restart", Button: "Restart now",
			Text: "Every vault is a small virtual machine. That part of Windows is on after a restart."}, false
	case !s.Installed:
		return setupState{Title: "Set up Credential Vault", Action: "install", Button: "Set up…",
			Text: "Your vaults run in a protected part of Windows with an account of its own, so the other programs you run cannot read them.\nWindows asks for an administrator once, to put that in place. After that, everything works without one."}, false
	case s.Version != u.version:
		return setupState{Title: "Finish the update", Action: "install", Button: "Update…",
			Text: "This is version " + u.version + ", and version " + s.Version + " is installed. Your vaults are kept; open ones lock.\nWindows asks for an administrator."}, false
	}
	return setupState{}, true
}

func (u *ui) setupMessage(what string) {
	switch what {
	case "state":
		if u.pages.setup.Load() {
			u.showSetup()
		}
	case "install":
		if u.manage {
			u.install()
		}
	case "restart":
		if u.manage && u.layout.Check().Installed && !u.layout.Check().Hypervise {
			c := exec.Command(filepath.Join(os.Getenv("SystemRoot"), "System32", "shutdown.exe"), "/r", "/t", "0")
			if err := c.Run(); err != nil {
				u.note("Windows did not restart: " + err.Error())
			}
		}
	}
}

func (u *ui) note(s string) {
	u.mu.Lock()
	u.said.Note, u.noted = s, s
	u.mu.Unlock()
	u.showSetup()
}

// install runs the one step that needs an administrator, then moves to the
// installed copy of this program: the service talks to no other.
func (u *ui) install() {
	u.mu.Lock()
	u.setting, u.noted, u.said.Note = true, "", "Setting up…"
	u.mu.Unlock()
	u.showSetup()
	defer func() {
		u.mu.Lock()
		u.setting = false
		u.mu.Unlock()
	}()
	code, err := elevate(u.owner(), filepath.Join(u.dir, "cv-service.exe"), `install "`+u.dir+`"`)
	switch {
	case errors.Is(err, windows.ERROR_CANCELLED):
		u.note("Nothing was changed.")
		return
	case err != nil:
		u.note(err.Error())
		return
	case code != 0 && code != 3010:
		u.note(fmt.Sprintf("Setting up did not work (%d). Run \"cv-service install\" from an administrator's PowerShell to see why.", code))
		return
	}
	there := filepath.Join(u.layout.Program, "Credential Vault.exe")
	if self, err := os.Executable(); err == nil && !strings.EqualFold(self, there) {
		// The next one waits until this one has gone.
		if err := exec.Command(there, "-after", fmt.Sprint(os.Getpid())).Start(); err != nil {
			u.note(err.Error())
			return
		}
		u.app.Quit()
	}
}

// azPath puts the app's az first on the system PATH. Windows asks for an
// administrator, once for this PC.
func (u *ui) azPath(context.Context) error {
	if u.layout.AzFirst() {
		return nil
	}
	code, err := elevate(u.owner(), filepath.Join(u.layout.Program, install.ServiceExe), install.AzArg)
	switch {
	case errors.Is(err, windows.ERROR_CANCELLED):
		return errors.New("nothing was changed: the first time, Windows needs an administrator's yes")
	case err != nil:
		return err
	case code != 0 || !u.layout.AzFirst():
		return fmt.Errorf("the system PATH was not changed (%d). Run \"cv-service %s\" from an administrator's PowerShell to see why", code, install.AzArg)
	}
	return nil
}

type shellExecuteInfo struct {
	size, mask            uint32
	hwnd                  uintptr
	verb, file, args, dir *uint16
	show                  int32
	inst, idList          uintptr
	class                 *uint16
	classKey              uintptr
	hotKey                uint32
	icon, process         uintptr
}

// elevate runs exe as an administrator, after Windows asked, and waits.
func elevate(owner windows.HWND, exe, args string) (uint32, error) {
	const noClose, noConsole = 0x40, 0x8000
	i := shellExecuteInfo{mask: noClose | noConsole, hwnd: uintptr(owner), verb: windows.StringToUTF16Ptr("runas"),
		file: windows.StringToUTF16Ptr(exe), args: windows.StringToUTF16Ptr(args)}
	i.size = uint32(unsafe.Sizeof(i))
	r, _, err := windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW").Call(uintptr(unsafe.Pointer(&i)))
	if r == 0 {
		return 0, err
	}
	h := windows.Handle(i.process)
	defer windows.CloseHandle(h)
	if _, err := windows.WaitForSingleObject(h, windows.INFINITE); err != nil {
		return 0, err
	}
	var code uint32
	err = windows.GetExitCodeProcess(h, &code)
	return code, err
}
