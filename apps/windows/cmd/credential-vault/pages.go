package main

import (
	_ "embed"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
)

// The page shown while the vaults cannot be used yet: before the first vault,
// after an update, or when Windows' virtual machines are off.
var (
	//go:embed setup/setup.html
	setupHTML []byte
	//go:embed setup/setup.js
	setupJS []byte
	//go:embed setup/setup.css
	setupCSS []byte
)

// pages serves the app's page from uiDir, or the setup page.
type pages struct {
	uiDir string
	setup atomic.Bool
}

func (p *pages) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.EscapedPath()
	var a Asset
	switch {
	case p.setup.Load() && (path == "/" || path == "/index.html"):
		a = embedded(setupHTML, "text/html; charset=utf-8")
	case path == "/setup.js":
		a = embedded(setupJS, "text/javascript; charset=utf-8")
	case path == "/setup.css":
		a = embedded(setupCSS, "text/css; charset=utf-8")
	default:
		a = ServeUI(p.uiDir, schemeName+"://"+schemeHost+path)
	}
	for k, v := range a.Headers {
		w.Header().Set(k, v)
	}
	w.WriteHeader(a.Status)
	_, _ = w.Write(a.Body)
}

func embedded(b []byte, mime string) Asset {
	return Asset{Status: 200, MIME: mime, Body: b, Headers: assetHeaders(mime, len(b))}
}

// clearEnv drops what other programs could set for this one to change how its
// pages load: Wails' development switches, and WebView2's (a debugging port,
// another browser, a proxy).
func clearEnv() {
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		up := strings.ToUpper(name)
		if strings.HasPrefix(up, "WAILS_") || strings.HasPrefix(up, "WEBVIEW2_") || strings.HasPrefix(up, "COREWEBVIEW2_") || up == "FRONTEND_DEVSERVER_URL" {
			_ = os.Unsetenv(name)
		}
	}
}

// fromOurPage refuses a message that is not from our own page. Windows gives a
// frame inside the page a channel of its own, so these are from the top.
func fromOurPage(sender string) bool {
	u, err := url.Parse(sender)
	return err == nil && u.Scheme == schemeName && u.Host == schemeHost && u.User == nil
}

// webLink returns the address of an "open:" message when a browser may open it.
func webLink(msg string) (string, bool) {
	raw, ok := strings.CutPrefix(msg, "open:")
	if !ok || len(raw) > 2048 {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || u.Scheme != "https" && u.Scheme != "http" {
		return "", false
	}
	return u.String(), true
}

func isReminder(msg []byte) bool {
	var peek struct {
		Event string `json:"event"`
	}
	return json.Unmarshal(msg, &peek) == nil && peek.Event == "vault.reminder"
}
