//go:build fakes

// Command cv-uitest starts a credential-vault engine on fakes and serves
// the UI plus the test-only WebSocket bridge for Playwright.
//
// Every file in this package is built only with -tags fakes. A release
// build of ./cmd/cv-uitest compiles nothing.
package main
