//go:build windows && vmtest

package loginbox

import (
	"context"
	"encoding/base64"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

// TestBox uses the real browser in its real window, on a desktop of its own.
// CV_BOX_IMAGE names the folder of its image.
func TestBox(t *testing.T) {
	dir := os.Getenv("CV_BOX_IMAGE")
	if dir == "" {
		t.Skip("set CV_BOX_IMAGE")
	}
	b := New(Config{Dirs: []string{t.TempDir(), dir}, Window: func(_ context.Context, title string) (io.ReadWriteCloser, error) {
		here, there := net.Pipe()
		go func() { _ = Show(title, there) }()
		return here, nil
	}})
	if !b.Available() {
		t.Fatal("no image")
	}
	// ready waits for the bar on top of the page: dark, with a green line.
	ready := func(w *window) (scale int32) {
		t.Helper()
		for end := time.Now().Add(25 * time.Second); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
			w.mu.Lock()
			pix, ww := w.pix, w.w
			for _, s := range []int{1, 2} {
				if i := (47*s*ww + 300) * 4; len(pix) > i+4 && pix[i+1] > 150 && pix[i+2] < 90 && pix[i] < 140 {
					scale = int32(s)
				}
			}
			w.mu.Unlock()
			if scale != 0 {
				time.Sleep(700 * time.Millisecond)
				return scale
			}
		}
		w.picture(t, "browser-late.png")
		t.Fatal("the page did not come")
		return 0
	}
	click := func(w *window, x, y int32) {
		at := uintptr(uint32(y)<<16 | uint32(x)&0xffff)
		w.say(0x0200, 0, at)
		time.Sleep(100 * time.Millisecond)
		w.say(0x0201, 1, at)
		time.Sleep(50 * time.Millisecond)
		w.say(0x0202, 0, at)
		time.Sleep(300 * time.Millisecond)
	}

	sealed, closed := make(chan string, 1), make(chan struct{}, 2)
	key := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	t0 := time.Now()
	if err := b.OpenToken(port.TokenRequest{URL: "https://example.com/", Title: "Test", Label: "Test one", Key: key},
		func(m []byte) error { sealed <- string(m); return nil }, func() { closed <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	w := theWindow(t)
	k := ready(w)
	t.Log("page after", time.Since(t0))
	click(w, 300*k, 23*k)
	for _, c := range "s3cret-Token_{}" {
		w.say(0x0102, uintptr(c), 0)
	}
	time.Sleep(500 * time.Millisecond)
	w.picture(t, "browser-token.png")
	w.say(0x0100, 0x0d, 0)
	select {
	case m := <-sealed:
		if strings.Contains(m, "s3cret") {
			t.Error("the token was not sealed")
		}
	case <-time.After(10 * time.Second):
		w.picture(t, "browser-stuck.png")
		t.Fatal("the token did not come")
	}

	// Another one closes this one; its Cancel closes it.
	if err := b.Open(port.Request{URL: "https://example.com/", Code: "ABCD-EFGH", Title: "Test"}, func() { closed <- struct{}{} }); err != nil {
		t.Fatal(err)
	}
	<-closed
	time.Sleep(300 * time.Millisecond)
	w = theWindow(t)
	k = ready(w)
	w.picture(t, "browser-code.png")
	x, _ := w.client()
	click(w, x-68*k, 23*k)
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		t.Fatal("Cancel did not close it")
	}
	b.Close()
}
