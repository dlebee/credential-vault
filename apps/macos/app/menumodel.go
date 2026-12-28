package main

import (
	"fmt"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

const (
	actionLock   = "lock"
	actionUnlock = "unlock"
)

// MenuVault is one enabled vault row in the menu bar item.
type MenuVault struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	Action    string `json:"action"`
	Remaining string `json:"remaining,omitempty"`
	Title     string `json:"title"`
	Icon      string `json:"icon"` // SVG, see MenuIcon
}

// MenuModel is the menu bar item built from vault status and the clock.
type MenuModel struct {
	Vaults    []MenuVault `json:"vaults"`
	CountLine string      `json:"countLine"`
	Soonest   string      `json:"soonest"`
	AnyOpen   bool        `json:"anyOpen"`
	Icon      string      `json:"icon"`             // SVG, see MenuIcon
	Frames    []string    `json:"frames,omitempty"` // played first, see MenuFrames
	MenuBar   bool        `json:"menuBar"`
	OpenCount int         `json:"openCount"`
	LockCount int         `json:"lockCount"`
	// ShowBuddy is whether the menu offers "Show vault buddy": the caller
	// sets it from CanShowBuddy.
	ShowBuddy bool `json:"showBuddy"`
	level     float64
}

// FormatMSS formats a remaining duration as m:ss. Negative values are 0:00.
func FormatMSS(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	sec := int(d / time.Second)
	return fmt.Sprintf("%d:%02d", sec/60, sec%60)
}

// BuildMenu builds the menu bar model from ListVaults and now.
// now is the engine clock (the real engine uses the wall clock).
func BuildMenu(vaults []engine.Vault, now time.Time, menuBar bool) MenuModel {
	out := MenuModel{
		Vaults:  make([]MenuVault, 0, len(vaults)),
		MenuBar: menuBar,
		Icon:    MenuIcon(false, 0),
	}
	var soonest time.Duration
	level := 1.0
	haveSoonest := false
	for _, v := range vaults {
		state := v.State
		if state == "" {
			state = "locked"
		}
		row := MenuVault{Name: v.Name, State: state}
		// Name stays the key (Unlock and Lock use it); the title shows the
		// display name when there is one.
		shown := v.Name
		if v.Label != "" {
			shown = v.Label
		}
		if state == "open" {
			out.OpenCount++
			out.AnyOpen = true
			row.Action = actionLock
			left := time.Duration(0)
			if !v.OpenUntil.IsZero() {
				left = v.OpenUntil.Sub(now)
			}
			row.Remaining = FormatMSS(left)
			row.Title = shown + "  " + row.Remaining
			full := 1.0
			if v.UnlockFor > 0 {
				full = float64(left) / float64(v.UnlockFor)
			}
			row.Icon = MenuIcon(true, full)
			if !haveSoonest || left < soonest {
				soonest = left
				haveSoonest = true
				level = full
			}
		} else {
			out.LockCount++
			row.Action = actionUnlock
			row.Title = shown
			row.Icon = MenuIcon(false, 0)
		}
		out.Vaults = append(out.Vaults, row)
	}
	out.CountLine = fmt.Sprintf("%d open · %d locked", out.OpenCount, out.LockCount)
	if out.AnyOpen {
		out.Icon = MenuIcon(true, level)
		out.level = level
		if haveSoonest {
			out.Soonest = FormatMSS(soonest)
		}
	}
	return out
}

// ShouldShowBuddyOnReminder reports whether a reminder may bring the
// buddy panel forward: setup is done and at least one vault exists.
func ShouldShowBuddyOnReminder(setupDone bool, vaultCount int) bool {
	return setupDone && vaultCount > 0
}

// CanShowBuddy reports whether the buddy may be on screen at all: setup is
// done, at least one vault exists, and Settings > Vault buddy > Show (show)
// is not "never". The menu offers "Show vault buddy" when it holds.
func CanShowBuddy(setupDone bool, vaultCount int, show string) bool {
	return setupDone && vaultCount > 0 && show != "never"
}

// WantBuddy reports whether the buddy shows by itself: CanShowBuddy, and
// with show "open" only while a vault is open.
func WantBuddy(setupDone bool, vaultCount int, show string, anyOpen bool) bool {
	return CanShowBuddy(setupDone, vaultCount, show) && (show != "open" || anyOpen)
}
