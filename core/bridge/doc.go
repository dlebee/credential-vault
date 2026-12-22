// Package bridge is the transport-independent UI protocol between the
// Preact UI and [github.com/dlebee/credential-vault/core/engine].
//
// The shipped macOS app shows the UI in Wails windows and carries these
// messages as Wails raw messages. This package does not open
// a socket. A test-only WebSocket transport lives in core/bridge/wstest
// and is compiled only with the fakes build tag.
//
// Protocol id: cv.ui.v1. See README.md.
package bridge
