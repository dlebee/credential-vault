//go:build windows && vmtest && fakes

package host_test

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/boximage"
)

// TestBrowser opens the throwaway browser as the page does. CV_BOX_IMAGE names
// a folder with its image; "github" downloads the published one instead.
func TestBrowser(t *testing.T) {
	from := os.Getenv("CV_BOX_IMAGE")
	if from == "" {
		t.Skip("set CV_BOX_IMAGE")
	}
	w := newWorld(t)
	var parts atomic.Int64
	gone := make(chan string, 1)
	leave := make(chan struct{})
	w.browser = func(title string, c io.ReadWriteCloser) error {
		_, _ = c.Write(whp.Event{Kind: whp.EventScale, A: 1}.Bytes())
		_, _ = c.Write(whp.Event{Kind: whp.EventSize, A: 1000, B: 680}.Bytes())
		go func() { <-leave; _ = c.Close() }()
		var s whp.Shown
		for whp.ReadShown(c, &s) == nil {
			parts.Add(1)
		}
		gone <- title
		return nil
	}
	p := w.open()
	type view struct {
		Available, Open, CanGet, Getting bool
		Done, Total                      int64
		GetError                         string
	}
	state := func() (v view) {
		t.Helper()
		if err := json.Unmarshal(p.do("loginbox.state", nil), &v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := state(); v.Available || !v.CanGet {
		t.Fatalf("a development version must offer the published browser: %+v", v)
	}
	if from == "github" {
		p.do("loginbox.get", nil)
		t0, last := time.Now(), view{}
		for last = state(); last.Getting && time.Since(t0) < 95*time.Second; last = state() {
			time.Sleep(500 * time.Millisecond)
		}
		if last.Getting || last.GetError != "" || !last.Available {
			t.Fatalf("after %v: %+v", time.Since(t0), last)
		}
		t.Logf("downloaded %d MB in %v", last.Total>>20, time.Since(t0).Round(time.Second))
	} else {
		dir := filepath.Join(p.root(), "loginbox")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, f := range []string{"Image", "initramfs.gz", "disk.img"} {
			if err := os.Link(filepath.Join(from, f), filepath.Join(dir, f)); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(filepath.Join(dir, "VERSION"), []byte(boximage.Version), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	open := map[string]any{"vault": "work", "plugin": "azure", "url": "https://example.com/", "code": "ABCD-EFGH", "title": "Azure CLI sign-in"}
	p.do("loginbox.open", open)
	if !state().Open {
		t.Fatal("not open")
	}
	for end := time.Now().Add(20 * time.Second); parts.Load() < 4; time.Sleep(100 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("nothing was drawn")
		}
	}
	p.do("loginbox.close", nil)
	if title := <-gone; title != "Opened at example.com: Azure CLI sign-in (throwaway browser)" {
		t.Error(title)
	}
	// The person closes the window: the page hears of it.
	p.do("loginbox.open", open)
	close(leave)
	for end := time.Now().Add(5 * time.Second); state().Open; time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("still open after its window closed")
		}
	}
}
