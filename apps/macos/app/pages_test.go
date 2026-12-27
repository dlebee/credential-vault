package main

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/dlebee/credential-vault/apps/bootsum"
)

func pinnedPages(t *testing.T) (dir string, want *[32]byte) {
	t.Helper()
	dir = t.TempDir()
	files := map[string][]byte{
		"index.html":      []byte(`<div id="app"></div>`),
		"app.js":          []byte("start()"),
		"assets/a.css":    []byte("body{}"),
		"docs/index.html": []byte("docs"),
	}
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	sum, err := bootsum.TreeDigest(files)
	if err != nil {
		t.Fatal(err)
	}
	return dir, &sum
}

// A packaged app serves the page files it checked at start, from memory.
// What another program does to the files afterwards reaches no window.
func TestCheckedPagesAreServedFromMemory(t *testing.T) {
	dir, want := pinnedPages(t)
	pages, err := loadPages(dir, want)
	if err != nil {
		t.Fatal(err)
	}
	if !pages.Checked() {
		t.Fatal("pages with a digest are served from the folder")
	}
	// After the check: a script is rewritten, one is added, and then the
	// whole folder goes.
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("steal()"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "more.js"), []byte("steal()"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := pages.Serve("wails://localhost/app.js"); got.Status != 200 || string(got.Body) != "start()" {
		t.Fatalf("app.js after it was rewritten: %d %q", got.Status, got.Body)
	}
	if got := pages.Serve("wails://localhost/more.js"); got.Status != 404 {
		t.Fatalf("a file added after the check was served: %d", got.Status)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	for url, body := range map[string]string{
		"wails://localhost/":             `<div id="app"></div>`,
		"wails://localhost/index.html":   `<div id="app"></div>`,
		"wails://localhost/assets/a.css": "body{}",
		"wails://localhost/docs/":        "docs",
	} {
		got := pages.Serve(url)
		if got.Status != 200 || string(got.Body) != body {
			t.Errorf("%s: %d %q", url, got.Status, got.Body)
		}
		if got.Headers["Content-Security-Policy"] != CSP {
			t.Errorf("%s: no policy header", url)
		}
	}
	if got := pages.Serve("wails://localhost/assets/a.css"); got.MIME != "text/css; charset=utf-8" {
		t.Fatalf("type %q", got.MIME)
	}
	for _, url := range []string{
		"wails://localhost/missing.js",
		"wails://localhost/../../etc/passwd",
		"wails://localhost/%2e%2e/%2e%2e/etc/passwd",
		"wails://localhost/assets",
		"wails://elsewhere/app.js",
		"https://localhost/app.js",
		"wails://localhost/wails/runtime.js",
	} {
		if got := pages.Serve(url); got.Status != 404 {
			t.Errorf("%s: %d", url, got.Status)
		}
	}
	// The window's handler serves the same set.
	w := httptest.NewRecorder()
	uiHandler(pages).ServeHTTP(w, httptest.NewRequest("GET", "/app.js", nil))
	if w.Code != 200 || w.Body.String() != "start()" {
		t.Fatalf("handler: %d %q", w.Code, w.Body.String())
	}
}

// Page files that are not the ones the app was built with stop the start.
func TestChangedPagesRefuseTheStart(t *testing.T) {
	dir, want := pinnedPages(t)
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("steal()"), 0o644); err != nil {
		t.Fatal(err)
	}
	pages, err := loadPages(dir, want)
	if !errors.Is(err, bootsum.ErrPages) || pages != nil {
		t.Fatalf("pages %v, err %v", pages, err)
	}
	// Nothing is served by pages that were refused.
	if got := pages.Serve("wails://localhost/"); got.Status != 404 {
		t.Fatalf("refused pages served: %d", got.Status)
	}
	if _, err := loadPages(filepath.Join(dir, "missing"), want); !errors.Is(err, bootsum.ErrPages) {
		t.Fatalf("missing folder: %v", err)
	}
}

// A development build has no digest and serves the folder as it is.
func TestPagesWithoutADigestComeFromTheFolder(t *testing.T) {
	dir, _ := pinnedPages(t)
	pages, err := loadPages(dir, nil)
	if err != nil || pages.Checked() {
		t.Fatalf("%v, checked %v", err, pages.Checked())
	}
	if err := os.WriteFile(filepath.Join(dir, "app.js"), []byte("edited()"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := pages.Serve("wails://localhost/app.js"); got.Status != 200 || string(got.Body) != "edited()" {
		t.Fatalf("%d %q", got.Status, got.Body)
	}
}
