package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUIHandlerServesOnlyTheUI(t *testing.T) {
	abs, err := filepath.Abs("testdata/ui")
	if err != nil {
		t.Fatal(err)
	}
	h := uiHandler(&Pages{dir: abs})
	get := func(method, path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, path, nil))
		return w
	}
	w := get("GET", "/")
	if w.Code != 200 || !strings.Contains(w.Body.String(), `<div id="app">`) {
		t.Fatalf("index: %d %q", w.Code, w.Body.String())
	}
	paths := []string{
		"/wails/runtime", "/wails/runtime.js", "/wails/transport.js", "/wails/custom.js",
		"/wails/flags", "/wails/capabilities", "/wails/events/1", "/wails/stream/1",
		"/..%2fsecret.txt", "/%2e%2e/secret.txt",
	}
	for _, p := range paths {
		for _, m := range []string{"GET", "POST"} {
			if w := get(m, p); w.Code != 404 {
				t.Fatalf("%s %s: status %d", m, p, w.Code)
			}
		}
	}
	for _, p := range append(paths, "/", "/app.js") {
		w := get("GET", p)
		if got := w.Header().Values("Content-Security-Policy"); len(got) != 1 || got[0] != CSP {
			t.Fatalf("%s: CSP %q", p, got)
		}
		if w.Header().Get("X-Content-Type-Options") != "nosniff" || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%s: headers %v", p, w.Header())
		}
	}
}

func TestClearWailsEnv(t *testing.T) {
	t.Setenv("WAILS_UPDATER_HELPER", "1")
	t.Setenv("WAILS_UPDATER_HELPER_TARGET", "/tmp/x")
	t.Setenv("FRONTEND_DEVSERVER_URL", "http://127.0.0.1:1")
	t.Setenv("CV_KEEP", "1")
	clearWailsEnv()
	for _, k := range []string{"WAILS_UPDATER_HELPER", "WAILS_UPDATER_HELPER_TARGET", "FRONTEND_DEVSERVER_URL"} {
		if _, ok := os.LookupEnv(k); ok {
			t.Fatalf("%s is still set", k)
		}
	}
	if os.Getenv("CV_KEEP") != "1" {
		t.Fatal("another variable was dropped")
	}
}
