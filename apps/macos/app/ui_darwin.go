//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -fobjc-arc -mmacosx-version-min=13.3
#cgo LDFLAGS: -framework Cocoa -framework WebKit -framework ServiceManagement
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include "webview_darwin.h"

// cv_stop_notice shows one alert and returns when it is closed, or after
// five minutes. It has an OK button, or, when button is not NULL, that
// button and Quit. It returns 1 only when button was pressed. It needs no
// running app: it is for a start that is refused before any window exists.
static int cv_stop_notice(const char *title, const char *text, const char *button) {
	int pressed = 0;
	CFStringRef t = CFStringCreateWithCString(NULL, title, kCFStringEncodingUTF8);
	CFStringRef m = CFStringCreateWithCString(NULL, text, kCFStringEncodingUTF8);
	CFStringRef b = button != NULL ? CFStringCreateWithCString(NULL, button, kCFStringEncodingUTF8) : NULL;
	if (t != NULL && m != NULL) {
		CFOptionFlags answer = kCFUserNotificationCancelResponse;
		SInt32 err = CFUserNotificationDisplayAlert(300, kCFUserNotificationStopAlertLevel, NULL, NULL, NULL, t, m, b, b != NULL ? CFSTR("Quit") : NULL, NULL, &answer);
		pressed = b != NULL && err == 0 && (answer & 3) == kCFUserNotificationDefaultResponse;
	}
	if (b != NULL) CFRelease(b);
	if (t != NULL) CFRelease(t);
	if (m != NULL) CFRelease(m);
	return pressed;
}
*/
import "C"

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/wailsapp/wails/v3/pkg/application"
	"github.com/wailsapp/wails/v3/pkg/events"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
)

func init() { runtime.LockOSThread() }

const (
	mainWindowName  = "main"
	buddyWindowName = "buddy"
)

var (
	uiMu      sync.Mutex
	uiApp     *App
	uiTrans   *WebTransport
	uiWails   *application.App
	uiMain    *application.WebviewWindow
	uiBuddy   *application.WebviewWindow
	uiQuitReq bool
	uiOrder   inOrder
)

// noTransport takes the place of Wails' own runtime transport. Pages have
// raw messages only: no calls, no Wails events, no window or dialog API.
type noTransport struct{}

func (noTransport) Start(context.Context, *application.MessageProcessor) error { return nil }
func (noTransport) JSClient() []byte                                           { return nil }
func (noTransport) Stop() error                                                { return nil }
func (noTransport) DispatchWailsEvent(*application.CustomEvent)                {}

// stopNotice tells the user why the app will not start, in a window of
// its own: an app started from the Finder has no terminal to print to.
func stopNotice(title, text string) {
	ct, cm := C.CString(title), C.CString(text)
	defer C.free(unsafe.Pointer(ct))
	defer C.free(unsafe.Pointer(cm))
	C.cv_stop_notice(ct, cm, nil)
}

// stopNoticeWith is stopNotice with a button of its own beside Quit. It
// reports whether that button was pressed.
func stopNoticeWith(title, text, button string) bool {
	ct, cm, cb := C.CString(title), C.CString(text), C.CString(button)
	defer C.free(unsafe.Pointer(ct))
	defer C.free(unsafe.Pointer(cm))
	defer C.free(unsafe.Pointer(cb))
	return C.cv_stop_notice(ct, cm, cb) == 1
}

// installGuards adds our web view rules to Wails' windows.
func installGuards() error {
	if msg := C.cv_install_guards(); msg != nil {
		return errors.New(C.GoString(msg))
	}
	return nil
}

// runWails runs the app until it quits.
func runWails(ui *Pages, app *App) error {
	clearWailsEnv()
	if err := installGuards(); err != nil {
		return fmt.Errorf("web view rules: %w", err)
	}
	pages := uiHandler(ui)
	w := application.New(application.Options{
		Name: "Credential Vault",
		Assets: application.AssetOptions{
			Handler:        pages,
			Middleware:     func(http.Handler) http.Handler { return pages },
			DisableLogging: true,
		},
		Transport:                   noTransport{},
		RawMessageHandler:           handleMessage,
		DisableDefaultSignalHandler: true, // main.go has its own
		OnShutdown: func() {
			if app != nil {
				_ = app.Shutdown()
			}
		},
		ErrorHandler: func(err error) { log.Printf("window: %v", err) },
	})
	uiMu.Lock()
	uiApp = app
	uiWails = w
	uiTrans = NewWebTransport(evalJS)
	quit := uiQuitReq
	uiMu.Unlock()
	if quit { // asked to stop while starting; main.go shuts down
		return nil
	}
	w.Menu.SetApplicationMenu(mainMenu())
	w.Event.OnApplicationEvent(events.Mac.ApplicationDidFinishLaunching, func(*application.ApplicationEvent) {
		application.InvokeSync(func() {
			if err := openWindows(w); err != nil {
				log.Printf("windows: %v", err)
				if app != nil {
					_ = app.Shutdown()
				}
				os.Exit(1)
			}
		})
		startUI(app)
	})
	w.Event.OnApplicationEvent(events.Mac.ApplicationWillSleep, func(*application.ApplicationEvent) {
		sleepOrLock(NotifyWillSleep)
	})
	w.Event.OnApplicationEvent(events.Mac.ApplicationScreensDidSleep, func(*application.ApplicationEvent) {
		sleepOrLock(NotifyScreensDidSleep)
	})
	// A click on the Dock icon shows the main window. Wails would show every
	// hidden window, the buddy too.
	w.Event.RegisterApplicationEventHook(events.Mac.ApplicationShouldHandleReopen, func(e *application.ApplicationEvent) {
		e.Cancel()
		openMain()
	})
	return w.Run()
}

// openWindows makes both windows and finishes them natively in one turn of
// the main thread, so no page runs in a half-made window.
func openWindows(w *application.App) error {
	noMedia := map[application.PermissionType]application.Permission{
		application.PermissionMicrophone: application.PermissionDeny,
		application.PermissionCamera:     application.PermissionDeny,
	}
	mainWin := w.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:        mainWindowName,
		Title:       "Credential Vault",
		URL:         "/",
		Width:       860,
		Height:      600,
		MinWidth:    640,
		MinHeight:   420,
		Hidden:      true,
		Permissions: noMedia,
		Mac: application.MacWindow{
			TitleBar: application.MacTitleBar{AppearsTransparent: true, HideTitle: true, FullSizeContent: true},
		},
	})
	buddy := w.Window.NewWithOptions(application.WebviewWindowOptions{
		Name:          buddyWindowName,
		Title:         "Vault buddy",
		URL:           "/#/buddy",
		Width:         68,
		Height:        120,
		Frameless:     true,
		DisableResize: true,
		Hidden:        true,
		Permissions:   noMedia,
		Mac: application.MacWindow{
			Backdrop:    application.MacBackdropTransparent,
			CornerType:  application.MacWindowCornerTypeSquare, // borderless; the page draws the card
			WindowClass: application.MacWindowClassPanel,
			PanelPreferences: application.MacPanelPreferences{
				FloatingPanel:          true,
				BecomesKeyOnlyIfNeeded: true,
				NonActivating:          true,
			},
			WindowLevel: application.MacWindowLevelFloating,
			CollectionBehavior: application.MacWindowCollectionBehaviorCanJoinAllSpaces |
				application.MacWindowCollectionBehaviorFullScreenAuxiliary,
		},
	})
	if msg := C.cv_adopt(mainWin.NativeWindow(), buddy.NativeWindow()); msg != nil {
		return errors.New(C.GoString(msg))
	}
	// The close button puts the main window away. Wails would destroy it.
	mainWin.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		C.cv_main_close()
	})
	buddy.RegisterHook(events.Common.WindowClosing, func(e *application.WindowEvent) {
		e.Cancel()
		buddy.Hide()
	})
	mainWin.OnWindowEvent(events.Mac.WebViewDidFinishNavigation, func(*application.WindowEvent) {
		C.cv_main_loaded()
	})
	uiMu.Lock()
	uiMain, uiBuddy = mainWin, buddy
	uiMu.Unlock()
	mainWin.Show()
	return nil
}

func mainMenu() *application.Menu {
	menu := application.NewMenu()
	app := menu.AddSubmenu("Credential Vault")
	app.AddRole(application.About)
	app.AddSeparator()
	app.Add("Settings…").SetAccelerator("CmdOrCtrl+,").OnClick(func(*application.Context) { openSettings() })
	app.AddSeparator()
	app.AddRole(application.Hide)
	app.AddRole(application.HideOthers)
	app.AddRole(application.ShowAll)
	app.AddSeparator()
	app.AddRole(application.Quit)
	edit := menu.AddSubmenu("Edit")
	edit.AddRole(application.Undo)
	edit.AddRole(application.Redo)
	edit.AddSeparator()
	edit.AddRole(application.Cut)
	edit.AddRole(application.Copy)
	edit.AddRole(application.Paste)
	edit.AddRole(application.SelectAll)
	window := menu.AddSubmenu("Window")
	window.AddRole(application.Minimise)
	window.AddRole(application.CloseWindow)
	window.AddSeparator()
	window.AddRole(application.BringAllToFront)
	return menu
}

// handleMessage is the only way in from a page.
func handleMessage(win application.Window, msg string, from *application.OriginInfo) {
	if win == nil || from == nil || !AcceptBridgeMessage(from.Origin, from.IsMainFrame) {
		return
	}
	uiOrder.take(win.Name(), msg, func(m string) { deliver(win, m) })
}

// deliver acts on one message, in order: JSON for the bridge, or one of a
// fixed list of window commands.
func deliver(win application.Window, msg string) {
	if strings.HasPrefix(msg, "{") {
		uiMu.Lock()
		tr := uiTrans
		uiMu.Unlock()
		if tr != nil {
			tr.Receive([]byte(msg))
		}
		return
	}
	cmd, ok := ParseWindowCommand(win.Name() == buddyWindowName, msg)
	if !ok {
		return
	}
	a := cmd.Args
	switch cmd.Name {
	case "openMain":
		openMain()
	case "moveBuddy":
		C.cv_buddy_move(C.double(a[0]), C.double(a[1]))
	case "buddySize":
		C.cv_buddy_size(C.double(a[0]), C.double(a[1]))
	case "buddyBubble":
		C.cv_buddy_bubble(C.double(a[0]), C.double(a[1]), C.double(a[2]))
	default: // theme:[system:]light|dark
		follow, dark := C.int(0), C.int(0)
		if strings.HasPrefix(cmd.Name, "theme:system:") {
			follow = 1
		}
		if strings.HasSuffix(cmd.Name, ":dark") {
			dark = 1
		}
		C.cv_main_theme(follow, dark)
	}
}

func windows() (mainWin, buddy *application.WebviewWindow) {
	uiMu.Lock()
	defer uiMu.Unlock()
	return uiMain, uiBuddy
}

// evalJS runs js in both windows, in the order of the calls. It never waits
// for the main thread: Shutdown runs there and may be waiting for a sender.
func evalJS(js string) error {
	application.InvokeAsync(func() {
		mainWin, buddy := windows()
		if mainWin != nil {
			mainWin.ExecJS(js)
		}
		if buddy != nil {
			buddy.ExecJS(js)
		}
	})
	return nil
}

func requestQuit() {
	uiMu.Lock()
	w := uiWails
	uiQuitReq = true
	uiMu.Unlock()
	if w != nil {
		application.InvokeAsync(w.Quit)
	}
}

//export goOpenMain
func goOpenMain() { go openMain() }

func openMain() {
	if w, _ := windows(); w != nil {
		w.Show()
		w.Focus()
	}
}

//export goOpenSettings
func goOpenSettings() { go openSettings() }

func openSettings() {
	if w, _ := windows(); w != nil {
		w.ExecJS("location.hash='#/DSettings'")
	}
	openMain()
}

//export goShowBuddy
func goShowBuddy() { go showBuddy() }

//export goAllowInAppNavigation
func goAllowInAppNavigation(rawURL *C.char) C.int {
	if AllowInAppNavigation(C.GoString(rawURL)) {
		return 1
	}
	return 0
}

//export goShouldOpenExternal
func goShouldOpenExternal(rawURL *C.char) C.int {
	if ShouldOpenExternal(C.GoString(rawURL)) {
		return 1
	}
	return 0
}

//export goOpenExternalOnLink
func goOpenExternalOnLink(rawURL *C.char, linkActivated C.int) C.int {
	if OpenExternalOnLink(C.GoString(rawURL), linkActivated != 0) {
		return 1
	}
	return 0
}

//export goLockAll
func goLockAll() {
	go lockAllNow()
}

func lockAllNow() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	if app != nil && app.Handler != nil {
		_ = app.Handler.LockAll()
		refreshMenu()
	}
}

//export goLockVault
func goLockVault(name *C.char) {
	vault := C.GoString(name)
	go func() {
		uiMu.Lock()
		app := uiApp
		uiMu.Unlock()
		if app != nil && app.Handler != nil && vault != "" {
			_ = app.Handler.LockVault(vault)
			refreshMenu()
		}
	}()
}

//export goUnlockVault
func goUnlockVault(name *C.char) {
	vault := C.GoString(name)
	go func() {
		uiMu.Lock()
		app := uiApp
		uiMu.Unlock()
		if app != nil && app.Handler != nil && vault != "" {
			_ = app.Handler.Unlock(context.Background(), vault, "unlock "+vault)
			refreshMenu()
		}
	}()
}

//export goSleepOrLock
func goSleepOrLock(name *C.char) { sleepOrLock(C.GoString(name)) }

func sleepOrLock(event string) {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	lockOn := false
	if app != nil && app.Settings != nil {
		if s, err := app.Settings.Get(); err == nil {
			lockOn = s.General.LockOnSleep
		}
	}
	if !ShouldLockOnSleep(event, lockOn) {
		return
	}
	go lockAllNow()
}

//export goRefreshMenu
func goRefreshMenu() { refreshMenu() }

// startUI connects the bridge to the windows and keeps the menu bar item, the
// buddy and the login item up to date.
func startUI(app *App) {
	SetReminderHandler(showBuddyOnReminder)
	if app != nil && app.Bridge != nil {
		_ = app.Bridge.Attach(uiTrans)
	}
	refreshMenu()
	applyBuddy()
	applyGeneralSettings()
	go func() {
		t := time.NewTicker(2 * time.Second)
		defer t.Stop()
		for range t.C {
			refreshMenu()
			applyBuddy()
			applyGeneralSettings()
		}
	}()
}

// menuOpen is whether the menu bar lock was last drawn open, once menuShown:
// it moves only when that changes. Guarded by uiMu.
var menuShown, menuOpen bool

func refreshMenu() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	menuBar := true
	var vaults []engine.Vault
	if app != nil && app.Settings != nil {
		if s, err := app.Settings.Get(); err == nil {
			menuBar = s.General.MenuBar
		}
	}
	if app != nil && app.Engine != nil {
		if list, err := app.Engine.ListVaults(); err == nil {
			vaults = list
		}
	} else if app != nil && app.Handler != nil && app.Handler.Engine != nil {
		if list, err := app.Handler.Engine.ListVaults(); err == nil {
			vaults = list
		}
	}
	model := BuildMenu(vaults, time.Now(), menuBar)
	done, count, show, _ := buddyFacts(app)
	model.ShowBuddy = CanShowBuddy(done, count, show)
	uiMu.Lock()
	if menuShown && menuOpen != model.AnyOpen {
		model.Frames = MenuFrames(model.AnyOpen, model.level)
	}
	menuShown, menuOpen = true, model.AnyOpen
	uiMu.Unlock()
	raw, err := json.Marshal(model)
	if err != nil {
		return
	}
	s := C.CString(string(raw))
	defer C.free(unsafe.Pointer(s))
	C.cv_set_menu(s)
}

// lastBuddy is the buddy state last applied (-1 none yet). The panel is
// shown or hidden only when the wanted state changes, so closing it by hand
// sticks until something changes, and so does showing it from the menu bar
// ("Show vault buddy") while no vault is open and Show is "open".
var lastBuddy = -1

// buddyFacts reads what decides the buddy: whether setup is done, how many
// vaults exist, Settings > Vault buddy > Show, and whether a vault is open.
func buddyFacts(app *App) (done bool, count int, show string, anyOpen bool) {
	if app == nil || app.Engine == nil {
		return false, 0, "", false
	}
	if d, err := app.Engine.SetupDone(); err == nil {
		done = d
	}
	if list, err := app.Engine.ListVaults(); err == nil {
		count = len(list)
		for _, v := range list {
			if v.State == "open" {
				anyOpen = true
				break
			}
		}
	}
	if app.Settings != nil {
		if s, err := app.Settings.Get(); err == nil {
			show = s.Buddy.Show
		}
	}
	return done, count, show, anyOpen
}

func applyBuddy() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	show := 0
	// Never with no vault: setup done and at least one vault.
	if WantBuddy(buddyFacts(app)) {
		show = 1
	}
	uiMu.Lock()
	changed := show != lastBuddy
	lastBuddy = show
	uiMu.Unlock()
	if !changed {
		return
	}
	if show == 1 {
		showBuddy()
	} else if _, b := windows(); b != nil {
		b.Hide()
	}
}

func showBuddyOnReminder() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	if app == nil || app.Engine == nil {
		return
	}
	done, err := app.Engine.SetupDone()
	if err != nil || !done {
		return
	}
	list, err := app.Engine.ListVaults()
	if err != nil || !ShouldShowBuddyOnReminder(done, len(list)) {
		return
	}
	showBuddy()
}

func showBuddy() {
	if _, b := windows(); b != nil {
		C.cv_buddy_keep_on_screen()
		b.Show()
	}
}

var (
	loginMu       sync.Mutex
	lastLoginWant *bool
	lastMenuBar   *bool
)

type nativeLoginItem struct{}

func (nativeLoginItem) SetEnabled(on bool) error {
	var cerr *C.char
	flag := C.int(0)
	if on {
		flag = 1
	}
	rc := C.cv_set_login_item(flag, &cerr)
	if rc == 0 {
		return nil
	}
	msg := "SMAppService failed"
	if cerr != nil {
		msg = C.GoString(cerr)
		C.free(unsafe.Pointer(cerr))
	}
	return errString(msg)
}

type errString string

func (e errString) Error() string { return string(e) }

func applyGeneralSettings() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	if app == nil || app.Settings == nil {
		return
	}
	s, err := app.Settings.Get()
	if err != nil {
		return
	}
	loginMu.Lock()
	loginChanged := lastLoginWant == nil || *lastLoginWant != s.General.StartAtLogin
	menuChanged := lastMenuBar == nil || *lastMenuBar != s.General.MenuBar
	wantLogin := s.General.StartAtLogin
	wantBar := s.General.MenuBar
	if loginChanged {
		v := wantLogin
		lastLoginWant = &v
	}
	if menuChanged {
		v := wantBar
		lastMenuBar = &v
	}
	loginMu.Unlock()

	if loginChanged {
		if err := SyncStartAtLogin(nativeLoginItem{}, wantLogin); err != nil {
			log.Printf("start at login: %v", err)
		}
	}
	if menuChanged {
		show := C.int(0)
		if wantBar {
			show = 1
		}
		C.cv_set_menubar(show)
	}
}

// keep the bridge import live for Attach's Transport type check
var _ bridge.Transport = (*WebTransport)(nil)
