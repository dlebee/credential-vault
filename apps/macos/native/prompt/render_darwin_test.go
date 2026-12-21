//go:build darwin && cgo && render && !manual

package prompt

import (
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// These tests draw the PIN window to PNG files without showing it: the
// window is built but never put on screen. They need AppKit's main loop,
// so they have their own build tag:
//
//	make -C apps/macos/native prompt
//	CV_PIN_SNAPSHOT_DIR=/some/dir go test -tags render -count=1 ./apps/macos/native/prompt -run Render
//
// Without CV_PIN_SNAPSHOT_DIR the images go to a temporary folder.

func TestMain(m *testing.M) {
	runtime.LockOSThread()
	startMainLoop()
	done := make(chan int, 1)
	go func() { done <- m.Run() }()
	go func() {
		code := <-done
		stopMainLoop()
		os.Exit(code)
	}()
	runMainLoop()
}

func TestRenderPINWindow(t *testing.T) {
	dir := os.Getenv("CV_PIN_SNAPSHOT_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	icon, _ := filepath.Abs("../../../../ui/src/assets/app-icon.png")
	if _, err := os.Stat(icon); err != nil {
		icon = ""
	}
	const reason = "Credential Vault needs it to use your security key."
	cases := []struct {
		name    string
		theme   string
		retries int
	}{
		{"dark-8", "dark", 8},
		{"light-8", "light", 8},
		{"dark-2", "dark", 2},
		{"light-1", "light", 1},
		{"dark-unknown", "dark", 0},
	}
	var height float64
	for _, c := range cases {
		out := filepath.Join(dir, "pin-"+c.name+".png")
		w, h, err := pinSnapshot(reason, c.retries, c.theme, icon, out)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if w != 440 || h < 260 || h > 420 {
			t.Fatalf("%s: window %.0f x %.0f pt, want 440 wide and 260 to 420 tall", c.name, w, h)
		}
		if c.name == "dark-8" {
			height = h
		}
		if c.name == "light-8" && h != height {
			t.Fatalf("light and dark windows differ in height: %.0f and %.0f", h, height)
		}
		f, err := os.Open(out)
		if err != nil {
			t.Fatal(err)
		}
		img, err := png.Decode(f)
		f.Close()
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		// The theme's surface fills the corner: #171a1f dark, #ffffff light.
		r, g, b, _ := img.At(2, img.Bounds().Dy()-2).RGBA()
		dark := r>>8 < 0x40 && g>>8 < 0x40 && b>>8 < 0x40
		if dark != (c.theme == "dark") {
			t.Fatalf("%s: corner pixel %02x%02x%02x is not the %s surface", c.name, r>>8, g>>8, b>>8, c.theme)
		}
		t.Logf("%s: %.0f x %.0f pt -> %s", c.name, w, h, out)
	}
}
