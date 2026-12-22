package main

import (
	"net/url"
	"sync"
)

// JSEval evaluates JavaScript in every attached web view. The macOS
// transport supplies this; tests record the source.
type JSEval func(js string) error

// WebTransport is the bridge.Transport for the Wails windows. Send delivers
// app-to-UI messages by running "window.cvReceive(...)" in them. The raw
// message handler calls Receive.
type WebTransport struct {
	eval JSEval

	mu      sync.Mutex
	receive func(msg []byte)
}

// NewWebTransport returns a transport that pushes through eval.
func NewWebTransport(eval JSEval) *WebTransport {
	return &WebTransport{eval: eval}
}

// Send implements bridge.Transport.
func (t *WebTransport) Send(msg []byte) error {
	if t == nil {
		return nil
	}
	if IsReminderMessage(msg) {
		notifyReminder()
	}
	js := CVReceiveJS(msg)
	t.mu.Lock()
	eval := t.eval
	t.mu.Unlock()
	if eval == nil {
		return nil
	}
	return eval(js)
}

// SetReceive implements bridge.Transport.
func (t *WebTransport) SetReceive(fn func(msg []byte)) {
	if t == nil {
		return
	}
	t.mu.Lock()
	t.receive = fn
	t.mu.Unlock()
}

// Receive is called with one JSON message from a page.
func (t *WebTransport) Receive(msg []byte) {
	if t == nil {
		return
	}
	t.mu.Lock()
	fn := t.receive
	t.mu.Unlock()
	if fn != nil {
		fn(msg)
	}
}

// AcceptBridgeMessage refuses a message that is not from our own page in the
// main frame. sender is the URL of the frame that sent it. Wails hands every
// message over, so this runs first on each one.
func AcceptBridgeMessage(sender string, mainFrame bool) bool {
	if !mainFrame {
		return false
	}
	u, err := url.Parse(sender)
	return err == nil && u.Scheme == schemeName && u.Host == schemeHost && u.User == nil
}
