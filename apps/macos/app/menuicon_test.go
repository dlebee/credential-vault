package main

import (
	"encoding/xml"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
)

func TestMenuIconIsValidAndTellsOpenFromLocked(t *testing.T) {
	icons := map[string]string{
		"locked": MenuIcon(false, 0),
		"full":   MenuIcon(true, 1),
		"half":   MenuIcon(true, 0.5),
		"empty":  MenuIcon(true, 0),
	}
	seen := map[string]string{}
	for name, svg := range icons {
		d := xml.NewDecoder(strings.NewReader(svg))
		for {
			if _, err := d.Token(); err == io.EOF {
				break
			} else if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if other, ok := seen[svg]; ok {
			t.Fatalf("%s and %s look the same", name, other)
		}
		seen[svg] = name
	}
	// Out of range levels stay in range.
	if MenuIcon(true, 7) != icons["full"] || MenuIcon(true, -1) != icons["empty"] {
		t.Fatal("level is not clamped")
	}
}

func TestBuildMenuIconFollowsTheVaultThatLocksFirst(t *testing.T) {
	now := time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)
	m := BuildMenu([]engine.Vault{
		{Name: "a", State: "open", UnlockFor: 10 * time.Minute, OpenUntil: now.Add(10 * time.Minute)},
		{Name: "b", State: "open", UnlockFor: 10 * time.Minute, OpenUntil: now.Add(5 * time.Minute)},
	}, now, true)
	if m.Icon != MenuIcon(true, 0.5) {
		t.Fatalf("icon %s", m.Icon)
	}
	// An open vault with no known window shows as open and full, never locked.
	m = BuildMenu([]engine.Vault{{Name: "a", State: "open", OpenUntil: now.Add(time.Minute)}}, now, true)
	if m.Icon != MenuIcon(true, 1) {
		t.Fatalf("icon without a window %s", m.Icon)
	}
}
