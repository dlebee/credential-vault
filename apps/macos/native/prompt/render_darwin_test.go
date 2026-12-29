//go:build darwin && cgo && render && !manual

package prompt

import (
	"image/png"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// These tests draw every native window to PNG files without showing it:
// each window is built but never put on screen. They need AppKit's main
// loop, so they have their own build tag:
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

var windows = []struct {
	kind  string
	width float64
}{
	{"secret", 480},
	{"secret-hint", 480},
	{"pin-8", 440},
	{"pin-2", 440},
	{"pin-0", 440},
	{"confirm", 460},
	{"recovery-show", 560},
	{"recovery-check", 520},
	{"recovery-check-skip", 520},
	{"recovery-ask", 520},
	{"pairing", 560},
	{"hosts", 560},
}

// Every window is drawn in both themes, the same size in each, with the
// theme's surface behind it.
func TestRenderWindows(t *testing.T) {
	dir := os.Getenv("CV_PIN_SNAPSHOT_DIR")
	if dir == "" {
		dir = t.TempDir()
	}
	icon, _ := filepath.Abs("../../../../ui/src/assets/app-icon.png")
	if _, err := os.Stat(icon); err != nil {
		icon = ""
	}
	for _, win := range windows {
		var heights [2]float64
		for i, theme := range []string{"dark", "light"} {
			out := filepath.Join(dir, win.kind+"-"+theme+".png")
			w, h, err := snapshot(win.kind, theme, icon, out)
			if err != nil {
				t.Fatal(err)
			}
			if w != win.width || h < 200 || h > 640 {
				t.Fatalf("%s %s: window %.0f x %.0f pt, want %.0f wide and 200 to 640 tall", win.kind, theme, w, h, win.width)
			}
			heights[i] = h
			f, err := os.Open(out)
			if err != nil {
				t.Fatal(err)
			}
			img, err := png.Decode(f)
			f.Close()
			if err != nil {
				t.Fatalf("%s %s: %v", win.kind, theme, err)
			}
			// The surface fills the corner: #171a1f dark, #ffffff light.
			r, g, b, _ := img.At(2, img.Bounds().Dy()-2).RGBA()
			dark := r>>8 < 0x40 && g>>8 < 0x40 && b>>8 < 0x40
			if dark != (theme == "dark") {
				t.Fatalf("%s %s: corner pixel %02x%02x%02x is not the %s surface", win.kind, theme, r>>8, g>>8, b>>8, theme)
			}
			t.Logf("%s %s: %.0f x %.0f pt -> %s", win.kind, theme, w, h, out)
		}
		if heights[0] != heights[1] {
			t.Fatalf("%s: dark and light differ in height: %.0f and %.0f", win.kind, heights[0], heights[1])
		}
	}
}

// confirmLayout's window height is the confirmation window's real height.
func TestRenderConfirmLayoutMatchesWindow(t *testing.T) {
	_, h, err := snapshot("confirm", "dark", "", filepath.Join(t.TempDir(), "c.png"))
	if err != nil {
		t.Fatal(err)
	}
	_, _, panel := confirmLayout("Unlock prod for Claude Code: run kubectl get pods in the payments namespace.")
	if panel != h {
		t.Fatalf("confirmLayout says %.0f pt, the window is %.0f pt", panel, h)
	}
}
