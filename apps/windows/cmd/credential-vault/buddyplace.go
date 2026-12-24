package main

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// Where the buddy goes: the top right of the desktop, until the person drags
// it somewhere; from then on there, after a restart too.

type box struct{ X, Y, W, H int }

func (b box) has(x, y int) bool { return x >= b.X && x < b.X+b.W && y >= b.Y && y < b.Y+b.H }

// spot is where the person left the buddy's pill, and how wide it was then.
type spot struct {
	X int `json:"x"`
	Y int `json:"y"`
	W int `json:"w"`
}

const buddyGap = 12 // from the edges of the desktop

// screenOf is the screen with the middle of the pill's top edge, if any does.
func screenOf(x, y, w int, screens []box) (box, bool) {
	for _, s := range screens {
		if s.has(x+w/2, y) {
			return s, true
		}
	}
	return box{}, false
}

// within moves b into s.
func (b box) within(s box) box {
	b.X = max(s.X, min(b.X, s.X+s.W-b.W))
	b.Y = max(s.Y, min(b.Y, s.Y+s.H-b.H))
	return b
}

// buddyHome is where a pill of this size belongs. The first screen is the main
// one. A spot on a screen that is not there now does not count. On the right
// half of a screen its right edge stays put when its width changes.
func buddyHome(at *spot, w, h int, screens []box) box {
	if at != nil {
		if s, ok := screenOf(at.X, at.Y, at.W, screens); ok {
			b := box{at.X, at.Y, w, h}
			if at.X+at.W/2 > s.X+s.W/2 {
				b.X += at.W - w
			}
			return b.within(s)
		}
	}
	if len(screens) == 0 {
		return box{0, 0, w, h}
	}
	s := screens[0]
	return box{s.X + s.W - w - buddyGap, s.Y + buddyGap, w, h}.within(s)
}

// buddyDragged is where a dragged buddy may be: on one screen, or across two
// that touch, but never partly off the desktop.
func buddyDragged(from, to box, screens []box) box {
	on := 0
	for _, c := range [][2]int{{to.X, to.Y}, {to.X + to.W - 1, to.Y}, {to.X, to.Y + to.H - 1}, {to.X + to.W - 1, to.Y + to.H - 1}} {
		for _, s := range screens {
			if s.has(c[0], c[1]) {
				on++
				break
			}
		}
	}
	if on == 4 {
		return to
	}
	for _, b := range []box{to, from} {
		if s, ok := screenOf(b.X, b.Y, b.W, screens); ok {
			return to.within(s)
		}
	}
	return from
}

func buddyFile(profile string) string { return filepath.Join(profile, "buddy.json") }

func loadSpot(profile string) *spot {
	b, err := os.ReadFile(buddyFile(profile))
	var s spot
	if err != nil || json.Unmarshal(b, &s) != nil || s.W < 1 {
		return nil
	}
	return &s
}

func saveSpot(profile string, s spot) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(profile, 0o700); err != nil {
		return err
	}
	tmp := buddyFile(profile) + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, buddyFile(profile))
}
