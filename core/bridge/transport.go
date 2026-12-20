package bridge

// Transport carries one JSON message in each direction.
//
// The macOS app implements this with WKScriptMessageHandler: Send
// evaluates JavaScript in the page, and the handler calls the Receive
// callback the bridge registered. Tests use [Memory].
type Transport interface {
	// Send delivers one app-to-UI message. msg is a complete JSON object.
	Send(msg []byte) error
	// SetReceive registers the callback the transport invokes for each
	// UI-to-app message. A nil callback means the bridge has detached.
	SetReceive(fn func(msg []byte))
}
