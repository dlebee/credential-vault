package main

import (
	"sync"
)

// JSEval evaluates JavaScript in every attached web view. The macOS
// transport supplies this; tests record the source.
type JSEval func(js string) error

// WebTransport is the bridge.Transport for WKWebView. Send delivers
// app-to-UI messages with evaluateJavaScript("window.cvReceive(...)").
// The script message handler named "cv" calls Receive.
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

// Receive is called by the WKScriptMessageHandler with one JSON message.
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

// AcceptBridgeMessage refuses a message that is not from cv://app in the
// main frame. Lab e22 checked the sender on every message.
func AcceptBridgeMessage(origin string, mainFrame bool) bool {
	return mainFrame && origin == "cv://app"
}
