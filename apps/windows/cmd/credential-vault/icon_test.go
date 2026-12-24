package main

import (
	"bytes"
	"image/color"
	"image/png"
	"os"
	"testing"
)

func TestTrayPNG(t *testing.T) {
	alpha := func(icon string, x, y int) uint32 {
		img, err := png.Decode(bytes.NewReader(TrayPNG(icon, color.RGBA{0, 0, 0, 255}, 72)))
		if err != nil {
			t.Fatal(err)
		}
		_, _, _, a := img.At(x+4, y+8).RGBA()
		return a >> 8
	}
	if a := alpha("locked", 14, 41); a < 200 { // the ring
		t.Fatalf("the locked body is not solid: %d", a)
	}
	if a := alpha("open1", 14, 35); a < 60 || a > 120 { // above the level
		t.Fatalf("an almost empty lock is not faint: %d", a)
	}
	if a := alpha("locked", 0, 0); a != 0 {
		t.Fatalf("the corner is drawn: %d", a)
	}
	if a, b := alpha("locked", 32, 6), alpha("open16", 32, 6); a < 200 || b > 100 {
		t.Fatalf("the loop does not open: %d %d", a, b)
	}
	if MenuIcon(true, 0.5) != MenuIcon(true, 0.49) || MenuIcon(true, 1) == MenuIcon(true, 0.5) {
		t.Fatal("levels")
	}
	if p := os.Getenv("CV_ICON_PICTURE"); p != "" {
		_ = os.WriteFile(p, TrayPNG("open8", color.RGBA{0, 0, 0, 255}, 256), 0o600)
	}
}
