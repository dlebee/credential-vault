package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/icon"
	"github.com/dlebee/credential-vault/core/engine"
)

func TestFormatMSS(t *testing.T) {
	cases := []struct {
		d    time.Duration
		want string
	}{
		{0, "0:00"},
		{5 * time.Second, "0:05"},
		{65 * time.Second, "1:05"},
		{15 * time.Minute, "15:00"},
		{-time.Second, "0:00"},
		{90*time.Second + 400*time.Millisecond, "1:30"},
	}
	for _, c := range cases {
		if got := FormatMSS(c.d); got != c.want {
			t.Fatalf("FormatMSS(%s)=%q want %q", c.d, got, c.want)
		}
	}
}

func TestBuildMenuLocked(t *testing.T) {
	now := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	m := BuildMenu([]engine.Vault{
		{Name: "prod", State: "locked"},
		{Name: "dev", State: "locked"},
	}, now, true)
	if m.AnyOpen || m.Soonest != "" || m.Icon != icon.Name(false, 0) {
		t.Fatalf("locked menu %+v", m)
	}
	if m.CountLine != "0 open · 2 locked" {
		t.Fatalf("count %q", m.CountLine)
	}
	if len(m.Vaults) != 2 || m.Vaults[0].Action != actionUnlock || m.Vaults[0].Title != "prod" {
		t.Fatalf("rows %+v", m.Vaults)
	}
	if !m.MenuBar {
		t.Fatal("menuBar")
	}
}

func TestBuildMenuSoonest(t *testing.T) {
	now := time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)
	m := BuildMenu([]engine.Vault{
		{Name: "prod", State: "open", OpenUntil: now.Add(4*time.Minute + 5*time.Second)},
		{Name: "dev", State: "open", OpenUntil: now.Add(90 * time.Second)},
		{Name: "lab", State: "locked"},
	}, now, true)
	if !m.AnyOpen || m.Icon == icon.Name(false, 0) {
		t.Fatalf("open menu %+v", m)
	}
	if m.Soonest != "1:30" {
		t.Fatalf("soonest %q", m.Soonest)
	}
	if m.CountLine != "2 open · 1 locked" {
		t.Fatalf("count %q", m.CountLine)
	}
	if m.Vaults[0].Action != actionLock || m.Vaults[0].Remaining != "4:05" {
		t.Fatalf("prod %+v", m.Vaults[0])
	}
	if m.Vaults[1].Remaining != "1:30" {
		t.Fatalf("dev %+v", m.Vaults[1])
	}
	if m.Vaults[2].Action != actionUnlock {
		t.Fatalf("lab %+v", m.Vaults[2])
	}
}

func TestBuildMenuHidesBar(t *testing.T) {
	m := BuildMenu(nil, time.Now(), false)
	if m.MenuBar {
		t.Fatal("menuBar should be off")
	}
	if m.CountLine != "0 open · 0 locked" {
		t.Fatalf("count %q", m.CountLine)
	}
	if m.Icon != icon.Name(false, 0) {
		t.Fatalf("icon %q", m.Icon)
	}
}

func TestShouldShowBuddyOnReminder(t *testing.T) {
	if !ShouldShowBuddyOnReminder(true, 1) {
		t.Fatal("setup done with a vault should show")
	}
	if ShouldShowBuddyOnReminder(false, 1) {
		t.Fatal("setup not done must not show")
	}
	if ShouldShowBuddyOnReminder(true, 0) {
		t.Fatal("no vault must not show")
	}
}

func TestBuildMenuShowsDisplayName(t *testing.T) {
	m := BuildMenu([]engine.Vault{{Name: "prod", Label: "Production", State: "locked"}, {Name: "dev", State: "locked"}}, time.Now(), true)
	titles := map[string]string{}
	for _, v := range m.Vaults {
		titles[v.Name] = v.Title
	}
	if titles["prod"] != "Production" || titles["dev"] != "dev" {
		t.Fatalf("titles %v", titles)
	}
}

func TestCanShowBuddy(t *testing.T) {
	for _, show := range []string{"", "always", "open"} {
		if !CanShowBuddy(true, 1, show) {
			t.Fatalf("show %q with a vault should offer the buddy", show)
		}
	}
	if CanShowBuddy(true, 1, "never") {
		t.Fatal("never must not offer the buddy")
	}
	if CanShowBuddy(false, 1, "always") {
		t.Fatal("setup not done must not offer the buddy")
	}
	if CanShowBuddy(true, 0, "always") {
		t.Fatal("no vault must not offer the buddy")
	}
}

func TestWantBuddy(t *testing.T) {
	cases := []struct {
		done    bool
		vaults  int
		show    string
		anyOpen bool
		want    bool
	}{
		{true, 1, "always", false, true},
		{true, 1, "", false, true},
		{true, 1, "open", false, false},
		{true, 1, "open", true, true},
		{true, 1, "never", true, false},
		{false, 1, "always", true, false},
		{true, 0, "always", false, false},
	}
	for _, c := range cases {
		if got := WantBuddy(c.done, c.vaults, c.show, c.anyOpen); got != c.want {
			t.Fatalf("WantBuddy(%v, %d, %q, %v) = %v", c.done, c.vaults, c.show, c.anyOpen, got)
		}
	}
}

func TestMenuModelCarriesShowBuddy(t *testing.T) {
	m := BuildMenu(nil, time.Now(), true)
	if m.ShowBuddy {
		t.Fatal("the entry is off until the caller sets it")
	}
	m.ShowBuddy = true
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"showBuddy":true`) {
		t.Fatalf("model %s", raw)
	}
}
