package main

import (
	"net/http"
	"os"
	"strings"
)

// uiHandler answers every request a Wails window makes, from the bundled UI
// directory and with our own headers. It stands in front of everything Wails
// serves (its runtime, calls, events and streams under /wails/), so none of
// that can be reached from a page.
func uiHandler(uiDir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asset := ServeUI(uiDir, schemeName+"://"+schemeHost+r.URL.EscapedPath())
		for k, v := range asset.Headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(asset.Status)
		_, _ = w.Write(asset.Body)
	})
}

// clearWailsEnv drops the environment variables Wails acts on. One set makes
// it replace an app bundle and exit instead of starting (its updater, which
// this app does not use); another points the windows at a development server.
func clearWailsEnv() {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, "WAILS_") || name == "FRONTEND_DEVSERVER_URL" {
			_ = os.Unsetenv(name)
		}
	}
}
