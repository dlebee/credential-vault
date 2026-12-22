package main

import "testing"

func TestAllowInAppNavigation(t *testing.T) {
	allow := []string{
		"wails://localhost/",
		"wails://localhost/#/DSettings",
		"wails://localhost/index.html",
		"about:blank",
		"ABOUT:BLANK",
	}
	for _, u := range allow {
		if !AllowInAppNavigation(u) {
			t.Fatalf("should allow %q", u)
		}
	}
	deny := []string{
		"",
		"https://github.com/login/device",
		"http://example.com",
		"file:///etc/passwd",
		"javascript:alert(1)",
		"about:srcdoc",
		"mailto:a@b.c",
	}
	for _, u := range deny {
		if AllowInAppNavigation(u) {
			t.Fatalf("should refuse %q", u)
		}
	}
}

func TestShouldOpenExternal(t *testing.T) {
	ok := []string{
		"https://github.com/login/device",
		"https://microsoft.com/devicelogin",
		"http://example.com/path",
		"HTTPS://login.microsoftonline.com/common/oauth2/deviceauth",
	}
	for _, u := range ok {
		if !ShouldOpenExternal(u) {
			t.Fatalf("should open %q", u)
		}
	}
	no := []string{
		"",
		"wails://localhost/",
		"file:///tmp/x",
		"javascript:alert(1)",
		"https://",
		"http://",
		"ftp://example.com",
		"mailto:a@b.c",
		"/relative",
	}
	for _, u := range no {
		if ShouldOpenExternal(u) {
			t.Fatalf("must not open %q", u)
		}
	}
}

func TestOpenExternalOnLink(t *testing.T) {
	if !OpenExternalOnLink("https://github.com/login/device", true) {
		t.Fatal("user-activated https link should open")
	}
	if OpenExternalOnLink("https://github.com/login/device", false) {
		t.Fatal("non-activated https must not open")
	}
	if OpenExternalOnLink("javascript:alert(1)", true) {
		t.Fatal("javascript must not open")
	}
	if OpenExternalOnLink("wails://localhost/", true) {
		t.Fatal("the page stays in the app")
	}
}
