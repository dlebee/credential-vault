package main

import (
	"os"
	"testing"
)

func TestBuddyPlace(t *testing.T) {
	one := []box{{0, 0, 1920, 1040}}
	two := []box{{0, 0, 1920, 1040}, {1920, 0, 1000, 800}}
	for name, c := range map[string]struct {
		at      *spot
		w, h    int
		screens []box
		want    box
	}{
		"first time: top right":      {nil, 68, 120, one, box{1840, 12, 68, 120}},
		"wider: still at the right":  {nil, 200, 120, one, box{1708, 12, 200, 120}},
		"where it was left":          {&spot{300, 400, 68}, 68, 120, one, box{300, 400, 68, 120}},
		"wider on the right half":    {&spot{1800, 400, 68}, 100, 120, one, box{1768, 400, 100, 120}},
		"slim on the right half":     {&spot{1800, 400, 68}, 36, 120, one, box{1832, 400, 36, 120}},
		"taller than the room below": {&spot{300, 1000, 68}, 68, 300, one, box{300, 740, 68, 300}},
		"on the second screen":       {&spot{2000, 40, 68}, 68, 120, two, box{2000, 40, 68, 120}},
		"that screen is gone":        {&spot{2000, 40, 68}, 68, 120, one, box{1840, 12, 68, 120}},
	} {
		if got := buddyHome(c.at, c.w, c.h, c.screens); got != c.want {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
	from := box{1840, 12, 68, 120}
	if got := buddyDragged(from, box{1900, -20, 68, 120}, one); got != (box{1852, 0, 68, 120}) {
		t.Error("off the desktop:", got)
	}
	if got := buddyDragged(from, box{1890, 12, 68, 120}, two); got != (box{1890, 12, 68, 120}) {
		t.Error("onto the next screen:", got)
	}
}

func TestBuddySpot(t *testing.T) {
	dir := t.TempDir()
	if loadSpot(dir) != nil {
		t.Fatal("a spot from nowhere")
	}
	if err := saveSpot(dir, spot{1, -2, 68}); err != nil {
		t.Fatal(err)
	}
	if s := loadSpot(dir); s == nil || *s != (spot{1, -2, 68}) {
		t.Fatal(s)
	}
	_ = os.WriteFile(buddyFile(dir), []byte("junk"), 0o600)
	if loadSpot(dir) != nil {
		t.Fatal("junk was read")
	}
}
