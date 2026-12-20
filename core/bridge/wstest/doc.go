//go:build fakes

// Package wstest is a test-only WebSocket transport for Playwright.
// It is compiled only with the fakes build tag. A release build never
// links it. The shipped app has no local web server.
package wstest
