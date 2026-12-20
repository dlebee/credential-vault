//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -fobjc-arc -mmacosx-version-min=13.3
#cgo LDFLAGS: -framework Cocoa -framework WebKit -framework ServiceManagement
#include <stdlib.h>
#include "webview_darwin.h"
*/
import "C"

import (
	"context"
	"encoding/json"
	"log"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
)

func init() { runtime.LockOSThread() }

var (
	uiMu     sync.Mutex
	uiApp    *App
	uiTrans  *WebTransport
	uiDirAbs string
)

func runAppKit(uiDir string, app *App) {
	uiMu.Lock()
	uiApp = app
	uiDirAbs = uiDir
	uiTrans = NewWebTransport(evalJS)
	uiMu.Unlock()
	SetReminderHandler(showBuddyOnReminder)
	if app != nil && app.Bridge != nil {
		_ = app.Bridge.Attach(uiTrans)
	}
	cdir := C.CString(uiDir)
	defer C.free(unsafe.Pointer(cdir))
	C.cv_run(cdir)
}

func evalJS(js string) error {
	s := C.CString(js)
	defer C.free(unsafe.Pointer(s))
	C.cv_eval(s)
	return nil
}

func requestQuit() {
	C.cv_quit()
}

//export goServeAsset
func goServeAsset(rawURL, uiDir *C.char, outLen *C.int, outMime **C.char, outStatus *C.int) unsafe.Pointer {
	asset := ServeUI(C.GoString(uiDir), C.GoString(rawURL))
	*outStatus = C.int(asset.Status)
	*outMime = C.CString(asset.MIME)
	*outLen = C.int(len(asset.Body))
	if len(asset.Body) == 0 {
		return nil
	}
	return C.CBytes(asset.Body)
}

//export goHandleMessage
func goHandleMessage(origin *C.char, mainFrame C.int, jsonMsg *C.char) {
	if !AcceptBridgeMessage(C.GoString(origin), mainFrame != 0) {
		return
	}
	uiMu.Lock()
	tr := uiTrans
	uiMu.Unlock()
	if tr != nil {
		tr.Receive([]byte(C.GoString(jsonMsg)))
	}
}

//export goCSP
func goCSP() *C.char {
	return C.CString(CSP)
}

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
func goSleepOrLock(name *C.char) {
	event := C.GoString(name)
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

//export goShutdown
func goShutdown() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	if app != nil {
		_ = app.Shutdown()
	}
}

//export goRefreshMenu
func goRefreshMenu() { refreshMenu() }

//export goUIReady
func goUIReady() {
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
// sticks until something changes.
var lastBuddy = -1

func applyBuddy() {
	uiMu.Lock()
	app := uiApp
	uiMu.Unlock()
	show := 0
	if app != nil && app.Engine != nil {
		// Never with no vault: setup done and at least one vault.
		if done, err := app.Engine.SetupDone(); err == nil && done {
			if list, err := app.Engine.ListVaults(); err == nil && len(list) > 0 {
				show = 1
			}
		}
	}
	if show == 1 && app != nil && app.Settings != nil {
		if s, err := app.Settings.Get(); err == nil {
			switch s.Buddy.Show {
			case "never":
				show = 0
			case "open":
				show = 0
				if list, err := app.Engine.ListVaults(); err == nil {
					for _, v := range list {
						if v.State == "open" {
							show = 1
							break
						}
					}
				}
			}
		}
	}
	uiMu.Lock()
	changed := show != lastBuddy
	lastBuddy = show
	uiMu.Unlock()
	if changed {
		C.cv_show_buddy(C.int(show))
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
	C.cv_show_buddy_force()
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
