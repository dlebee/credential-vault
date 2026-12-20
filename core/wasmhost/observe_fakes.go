//go:build fakes

package wasmhost

import (
	"context"
	"errors"
	"sync"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// hostReplyHook, when set, receives every host-call response written back
// to plugin.wasm. Tests install it with ObserveHostReplies.
var (
	hostReplyMu   sync.Mutex
	hostReplyHook func(method string, response []byte)
)

// noteHostReply copies reply and calls the observer, if one is set.
// Method lookup happens here so a release build never decodes for tests.
func noteHostReply(msg protocol.Message, reply []byte) {
	hostReplyMu.Lock()
	fn := hostReplyHook
	hostReplyMu.Unlock()
	if fn == nil {
		return
	}
	method := ""
	if req, err := msg.Request(); err == nil {
		method = req.Method
	}
	fn(method, append([]byte(nil), reply...))
}

// ObserveHostReplies sets fn to receive every JSON-RPC response that the
// host writes back to plugin.wasm after a cv call. Passing nil clears the
// observer. The callback runs on the guest-call goroutine and must not
// call back into the same plugin.
func ObserveHostReplies(fn func(method string, response []byte)) {
	hostReplyMu.Lock()
	hostReplyHook = fn
	hostReplyMu.Unlock()
}

// CallExport runs a guest export that is not start, stop, ui, or merge.
// Tests use it for the hostile plugin's try_fs, try_net, spin, and hog.
func CallExport(p *Plugin, ctx context.Context, name string, input []byte) ([]byte, error) {
	if p == nil {
		return nil, errors.New("wasmhost: nil plugin")
	}
	if ctx == nil {
		return nil, errors.New("wasmhost: nil context")
	}
	return p.callExport(ctx, name, input)
}
