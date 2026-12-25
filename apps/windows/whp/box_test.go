//go:build windows && vmtest

package whp_test

import (
	"image"
	"image/png"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/whp"
)

// TestBox opens a page in the throwaway browser and looks at the screen. It
// needs the browser's image: CV_BOX_IMAGE names the folder.
func TestBox(t *testing.T) {
	dir := os.Getenv("CV_BOX_IMAGE")
	if dir == "" {
		t.Skip("set CV_BOX_IMAGE")
	}
	url := os.Getenv("CV_BOX_URL")
	if url == "" {
		url = "https://example.com/"
	}
	log := filepath.Join(t.TempDir(), "box.log")
	exe, _ := os.Executable()
	t0 := time.Now()
	b, err := whp.StartBox(whp.BoxConf{Dir: dir, W: 1000, H: 680, Log: log,
		Cmdline: "console=hvc0 quiet cvmode=device cvurl=" + url + " cvcode=ABCD-EFGH cvscale=1"}, exe, whp.BoxArg)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	t.Log("started", time.Since(t0))
	var mu sync.Mutex
	img, parts, seen := image.NewNRGBA(image.Rect(0, 0, 1, 1)), 0, time.Time{}
	go func() {
		var s whp.Shown
		for whp.ReadShown(b, &s) == nil {
			mu.Lock()
			if img.Rect.Dx() != s.W || img.Rect.Dy() != s.H {
				img = image.NewNRGBA(image.Rect(0, 0, s.W, s.H))
				t.Log("screen", s.W, s.H, time.Since(t0))
			}
			for y := range s.Area.H {
				for x := range s.Area.W {
					p := s.Pix[(y*s.Area.W+x)*4:]
					copy(img.Pix[img.PixOffset(s.X+x, s.Y+y):], []byte{p[2], p[1], p[0], 255})
				}
			}
			parts, seen = parts+1, time.Now()
			mu.Unlock()
		}
	}()
	picture := func(name string) {
		mu.Lock()
		defer mu.Unlock()
		if to := os.Getenv("CV_WINDOW_PICTURES"); to != "" {
			f, err := os.Create(filepath.Join(to, name))
			if err == nil {
				_ = png.Encode(f, img)
				_ = f.Close()
			}
		}
	}
	quiet := func(most time.Duration) { // until the picture stops changing
		for end := time.Now().Add(most); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
			mu.Lock()
			still := parts > 3 && time.Since(seen) > 1500*time.Millisecond
			mu.Unlock()
			if still {
				return
			}
		}
	}
	quiet(15 * time.Second)
	time.Sleep(2 * time.Second)
	picture("box-1.png")
	said, _ := os.ReadFile(log)
	t.Logf("%d parts\n%s", parts, said)
	if !strings.Contains(string(said), "network up") || !strings.Contains(string(said), "starting browser") {
		t.Fatal("the browser did not start")
	}
	if parts < 3 {
		t.Fatal("nothing was drawn")
	}
	_, _ = b.Write(whp.Event{whp.EventPointer, whp.MaxPointer / 2, whp.MaxPointer / 2}.Bytes())
	_, _ = b.Write(whp.Event{whp.EventSize, 1200, 800}.Bytes())
	time.Sleep(4 * time.Second)
	picture("box-2.png")
	mu.Lock()
	w, h := img.Rect.Dx(), img.Rect.Dy()
	mu.Unlock()
	if w != 1200 || h != 800 {
		t.Errorf("the screen is %dx%d", w, h)
	}
	// Alt+F4 is the window's business: closing it ends the VM.
	b.Close()
}
