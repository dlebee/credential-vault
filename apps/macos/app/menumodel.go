package main

import (
	"fmt"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

const (
	symbolLocked = "lock.fill"
	symbolOpen   = "lock.open.fill"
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
}

// MenuModel is the menu bar item built from vault status and the clock.
type MenuModel struct {
	Vaults    []MenuVault `json:"vaults"`
	CountLine string      `json:"countLine"`
	Soonest   string      `json:"soonest"`
	AnyOpen   bool        `json:"anyOpen"`
	Symbol    string      `json:"symbol"`
	MenuBar   bool        `json:"menuBar"`
	OpenCount int         `json:"openCount"`
	LockCount int         `json:"lockCount"`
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
		Symbol:  symbolLocked,
	}
	var soonest time.Duration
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
			if !haveSoonest || left < soonest {
				soonest = left
				haveSoonest = true
			}
		} else {
			out.LockCount++
			row.Action = actionUnlock
			row.Title = shown
		}
		out.Vaults = append(out.Vaults, row)
	}
	out.CountLine = fmt.Sprintf("%d open · %d locked", out.OpenCount, out.LockCount)
	if out.AnyOpen {
		out.Symbol = symbolOpen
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
