package main

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func uiRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	dir := filepath.Join(filepath.Dir(file), "testdata", "ui")
	abs, err := filepath.Abs(dir)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestServeUIIndexAndAssets(t *testing.T) {
	root := uiRoot(t)
	cases := []struct {
		url  string
		mime string
		want string
	}{
		{"wails://localhost/", "text/html; charset=utf-8", "<div id=\"app\">"},
		{"wails://localhost/#/buddy", "text/html; charset=utf-8", "<div id=\"app\">"},
		{"wails://localhost/index.html", "text/html; charset=utf-8", "app.js"},
		{"wails://localhost/app.js", "text/javascript; charset=utf-8", "cvReceive"},
		{"wails://localhost/app.css", "text/css; charset=utf-8", "margin"},
		{"wails://localhost/assets/app-icon.png", "image/png", "PNG"},
	}
	for _, tc := range cases {
		got := ServeUI(root, tc.url)
		if got.Status != 200 {
			t.Errorf("%s: status %d", tc.url, got.Status)
			continue
		}
		if got.MIME != tc.mime {
			t.Errorf("%s: mime %q want %q", tc.url, got.MIME, tc.mime)
		}
		if !strings.Contains(string(got.Body), tc.want) {
			t.Errorf("%s: body %q missing %q", tc.url, got.Body, tc.want)
		}
		if got.Headers["Content-Security-Policy"] != CSP {
			t.Errorf("%s: CSP %q", tc.url, got.Headers["Content-Security-Policy"])
		}
		if CSP != "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'" {
			t.Fatalf("CSP drifted from the brief: %q", CSP)
		}
	}
}

func TestServeUITraversalAndHost(t *testing.T) {
	root := uiRoot(t)
	secret := filepath.Join(filepath.Dir(root), "secret.txt")
	if err := os.WriteFile(secret, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Remove(secret) })

	bad := []string{
		"wails://localhost/../secret.txt",
		"wails://localhost/..%2fsecret.txt",
		"wails://localhost/%2e%2e/secret.txt",
		"wails://localhost/assets/../../secret.txt",
		"wails://evil/index.html",
		"https://app/index.html",
		"wails://localhost/missing.js",
		"wails://localhost/assets",
	}
	for _, u := range bad {
		got := ServeUI(root, u)
		if got.Status == 200 {
			t.Errorf("%s: served with 200", u)
		}
		if got.Headers["Content-Security-Policy"] != CSP {
			t.Errorf("%s: missing CSP on error response", u)
		}
		if strings.Contains(string(got.Body), "nope") {
			t.Errorf("%s: leaked file outside the UI dir", u)
		}
	}
}

func TestServeUIRefusesSymlinkedDirectory(t *testing.T) {
	uiDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(uiDir, "index.html"), []byte("<div id=\"app\"></div>"), 0o600); err != nil {
		t.Fatal(err)
	}
	outside := t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("leaked-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(uiDir, "leak")); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(uiDir)
	if err != nil {
		t.Fatal(err)
	}
	got := ServeUI(abs, "wails://localhost/leak/secret.txt")
	if got.Status == 200 {
		t.Fatal("symlinked directory served a file outside the UI dir")
	}
	if strings.Contains(string(got.Body), "leaked-secret") {
		t.Fatal("symlinked directory leaked a file outside the UI dir")
	}
	if got.Headers["Content-Security-Policy"] != CSP {
		t.Fatal("missing CSP on refused symlink response")
	}

	inside := filepath.Join(uiDir, "ok")
	if err := os.Mkdir(inside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(inside, "note.txt"), []byte("inside-ok"), 0o600); err != nil {
		t.Fatal(err)
	}
	ok := ServeUI(abs, "wails://localhost/ok/note.txt")
	if ok.Status != 200 || !strings.Contains(string(ok.Body), "inside-ok") {
		t.Fatalf("regular nested file: status %d body %q", ok.Status, ok.Body)
	}
}

func TestServeUIRejectsRelativeRoot(t *testing.T) {
	got := ServeUI("testdata/ui", "wails://localhost/")
	if got.Status == 200 {
		t.Fatal("relative UI dir must be refused")
	}
}

func TestServeUIBuiltDist(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller")
	}
	dist := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "ui", "dist"))
	if _, err := os.Stat(filepath.Join(dist, "index.html")); err != nil {
		t.Skip("ui/dist is not built")
	}
	got := ServeUI(dist, "wails://localhost/")
	if got.Status != 200 || got.MIME != "text/html; charset=utf-8" {
		t.Fatalf("index: status %d mime %s", got.Status, got.MIME)
	}
	js := ServeUI(dist, "wails://localhost/app.js")
	if js.Status != 200 || js.MIME != "text/javascript; charset=utf-8" {
		t.Fatalf("app.js: status %d mime %s", js.Status, js.MIME)
	}
	css := ServeUI(dist, "wails://localhost/app.css")
	if css.Status != 200 || css.MIME != "text/css; charset=utf-8" {
		t.Fatalf("app.css: status %d mime %s", css.Status, css.MIME)
	}
}
