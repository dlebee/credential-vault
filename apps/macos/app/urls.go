package main

import (
	"net/url"
	"strings"
)

// AllowInAppNavigation reports whether the web view may load rawURL.
// Only the wails: scheme and about:blank stay inside the window.
func AllowInAppNavigation(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	if strings.EqualFold(rawURL, "about:blank") {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, schemeName)
}

// ShouldOpenExternal reports whether rawURL may be opened in the
// default browser. Only http and https are allowed.
func ShouldOpenExternal(rawURL string) bool {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		return true
	default:
		return false
	}
}

// OpenExternalOnLink reports whether a cancelled navigation should
// open in the browser: a user-activated link (linkActivated) whose
// URL is http or https.
func OpenExternalOnLink(rawURL string, linkActivated bool) bool {
	return linkActivated && ShouldOpenExternal(rawURL)
}
