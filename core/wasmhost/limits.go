package wasmhost

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	// PageSize is the WebAssembly page size in bytes.
	PageSize = 65536

	// PageLimit is the most pages one linear memory may have (4 GiB).
	// wazero rejects a higher runtime cap by panicking; Load refuses it first.
	PageLimit uint32 = 65536

	// DefaultMaxPages is 128 MiB. Lab e20 contained a 1 GiB allocation at this cap.
	DefaultMaxPages uint32 = 2048

	// kernelPages is the Extism kernel module's declared minimum memory.
	kernelPages uint32 = 16

	// DefaultMaxInput is the largest params object or host request accepted.
	// It matches spec/protocol's message cap.
	DefaultMaxInput = protocol.MaxMessageBytes

	// DefaultMaxOutput is the largest plugin result or host reply accepted.
	DefaultMaxOutput = protocol.MaxMessageBytes

	// MaxVarKey is the longest name, in bytes, of a value a plugin keeps
	// between calls. Names are short words; plugins use a few dozen.
	MaxVarKey = 256

	// MaxVars is the most values a plugin keeps between calls. Their names
	// and bytes together also stay under the plugin's memory limit.
	MaxVars = 1024
)

// HostHandler answers one call the plugin makes through cv.
//
// req is one JSON-RPC message. For a request, the reply is a JSON-RPC
// response. For a notification (audit, log), the reply is empty and the
// error is nil when the app accepts it. A non-nil error fails the plugin
// call. The handler must return when ctx is cancelled: the sandbox cannot
// interrupt a Go call that ignores its context.
//
// The handler must not call back into the same Plugin. A second Call on
// that plugin returns an error until this one returns.
type HostHandler func(ctx context.Context, req json.RawMessage) (json.RawMessage, error)

// Limits is the sandbox for one plugin, and the callback that answers cv.
//
// A zero numeric field uses the Default* value. Host may be nil when the
// plugin never calls cv; a call then fails that plugin invocation.
type Limits struct {
	// MaxPages caps each linear memory (the plugin and the Extism kernel)
	// at MaxPages * PageSize.
	MaxPages uint32
	// MaxInput caps Call params and the message a plugin sends through cv.
	MaxInput int
	// MaxOutput caps the plugin result and the reply handed back through cv.
	MaxOutput int
	// Host answers cv. Load's only configuration argument is Limits, so the
	// callback lives here with the caps.
	Host HostHandler
}

func (l Limits) resolve() (Limits, error) {
	if l.MaxPages == 0 {
		l.MaxPages = DefaultMaxPages
	}
	if l.MaxPages > PageLimit {
		return Limits{}, fmt.Errorf("wasmhost: memory limit is %d pages, over the %d page limit", l.MaxPages, PageLimit)
	}
	if l.MaxPages < kernelPages {
		return Limits{}, fmt.Errorf("wasmhost: memory limit is %d pages, under the %d pages the kernel needs", l.MaxPages, kernelPages)
	}
	if l.MaxInput == 0 {
		l.MaxInput = DefaultMaxInput
	}
	if l.MaxOutput == 0 {
		l.MaxOutput = DefaultMaxOutput
	}
	if l.MaxInput < 0 || l.MaxOutput < 0 {
		return Limits{}, fmt.Errorf("wasmhost: size limit is negative")
	}
	if l.MaxInput > protocol.MaxMessageBytes || l.MaxOutput > protocol.MaxMessageBytes {
		return Limits{}, fmt.Errorf("wasmhost: size limit is over the %d byte protocol limit", protocol.MaxMessageBytes)
	}
	return l, nil
}
