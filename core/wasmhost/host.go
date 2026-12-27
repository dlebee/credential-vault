package wasmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sync"
	"sync/atomic"

	"github.com/dlebee/credential-vault/spec/protocol"
	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/api"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
)

// Plugin is one instantiated plugin.wasm. Call it from one goroutine at
// a time. Close releases the runtime. Close is safe to call twice.
type Plugin struct {
	rt       wazero.Runtime
	kernel   api.Module
	mod      api.Module
	limits   Limits
	sum      [32]byte
	vars     map[string][]byte
	varBytes int64
	varsMu   sync.Mutex
	closed   atomic.Bool
	busy     atomic.Bool
	stopped  atomic.Bool
}

// Load compiles wasmBytes and instantiates the plugin under limits.
// The bytes are copied. A cancelled ctx fails the load. Callers that
// bound _initialize should set a deadline on ctx.
func Load(ctx context.Context, wasmBytes []byte, limits Limits) (*Plugin, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	wasmBytes = bytes.Clone(wasmBytes)
	if len(wasmBytes) == 0 {
		return nil, errors.New("wasmhost: wasm is empty")
	}
	if len(kernelWasm) < 8 || string(kernelWasm[:4]) != "\x00asm" {
		return nil, errors.New("wasmhost: embedded Extism kernel is invalid")
	}
	resolved, err := limits.resolve()
	if err != nil {
		return nil, err
	}
	p := &Plugin{
		limits: resolved,
		sum:    sha256.Sum256(wasmBytes),
		vars:   map[string][]byte{},
	}
	if err := p.open(ctx, wasmBytes); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

// Sum is the SHA-256 of the wasm bytes passed to Load.
func (p *Plugin) Sum() [32]byte {
	return p.sum
}

// Close releases the plugin runtime. A second call returns nil.
// Close does not wait for Call. A Call that is still running fails
// once the runtime is gone.
func (p *Plugin) Close() error {
	if !p.closed.CompareAndSwap(false, true) {
		return nil
	}
	if p.rt == nil {
		return nil
	}
	if err := p.rt.Close(context.Background()); err != nil {
		return fmt.Errorf("wasmhost: close: %w", err)
	}
	return nil
}

// Call runs one exported method. method is start, stop, ui, or merge.
// params is that method's params object (stop may be empty). The result
// is the plugin's result object.
func (p *Plugin) Call(ctx context.Context, method string, params json.RawMessage) (json.RawMessage, error) {
	var out json.RawMessage
	err := p.withCall(ctx, func() error {
		prepared, err := p.prepare(method, params)
		if err != nil {
			return err
		}
		raw, err := p.exec(ctx, method, prepared)
		if err != nil {
			return err
		}
		out, err = p.adapt(method, raw)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// callExport runs a guest export that is not one of the four app methods.
// Tests use it for the hostile plugin. input is capped at MaxInput.
func (p *Plugin) callExport(ctx context.Context, name string, input []byte) ([]byte, error) {
	var out []byte
	err := p.withCall(ctx, func() error {
		if name == "" {
			return errors.New("wasmhost: export name is empty")
		}
		var err error
		out, err = p.exec(ctx, name, input)
		return err
	})
	return out, err
}

func (p *Plugin) withCall(ctx context.Context, fn func() error) (err error) {
	if err = ctx.Err(); err != nil {
		return err
	}
	if err = p.enter(); err != nil {
		return err
	}
	defer p.leave(&err)
	err = fn()
	return err
}

func (p *Plugin) enter() error {
	if p.closed.Load() {
		return errors.New("wasmhost: plugin is closed")
	}
	if p.dead() {
		return errors.New("wasmhost: plugin stopped after a trap or timeout")
	}
	if !p.busy.CompareAndSwap(false, true) {
		return errors.New("wasmhost: a call is already running")
	}
	return nil
}

func (p *Plugin) leave(errp *error) {
	if rec := recover(); rec != nil {
		*errp = fmt.Errorf("wasmhost: recovered panic: %v", rec)
	}
	p.noteClosed()
	p.busy.Store(false)
}

func (p *Plugin) dead() bool {
	if p.stopped.Load() {
		return true
	}
	if p.mod != nil && p.mod.IsClosed() {
		p.stopped.Store(true)
		return true
	}
	if p.kernel != nil && p.kernel.IsClosed() {
		p.stopped.Store(true)
		return true
	}
	return false
}

func (p *Plugin) noteClosed() {
	if p.mod != nil && p.mod.IsClosed() {
		p.stopped.Store(true)
	}
	if p.kernel != nil && p.kernel.IsClosed() {
		p.stopped.Store(true)
	}
}

func (p *Plugin) prepare(method string, params json.RawMessage) (json.RawMessage, error) {
	if len(params) > p.limits.MaxInput {
		return nil, fmt.Errorf("wasmhost: input is %d bytes, over the %d byte limit", len(params), p.limits.MaxInput)
	}
	switch method {
	case protocol.MethodStart:
		if _, err := protocol.DecodeStartParams(params); err != nil {
			return nil, fmt.Errorf("wasmhost: start: %w", err)
		}
	case protocol.MethodStop:
		if _, err := protocol.DecodeStopParams(params); err != nil {
			return nil, fmt.Errorf("wasmhost: stop: %w", err)
		}
		if len(bytes.TrimSpace(params)) == 0 {
			params = json.RawMessage(`{}`)
		}
	case protocol.MethodUI:
		if _, err := protocol.DecodeUIParams(params); err != nil {
			return nil, fmt.Errorf("wasmhost: ui: %w", err)
		}
	case protocol.MethodMerge:
		if _, err := protocol.DecodeMergeParams(params); err != nil {
			return nil, fmt.Errorf("wasmhost: merge: %w", err)
		}
	default:
		return nil, fmt.Errorf("wasmhost: method %q is not start, stop, ui, or merge", method)
	}
	return params, nil
}

func (p *Plugin) adapt(method string, raw []byte) (json.RawMessage, error) {
	raw = bytes.TrimSpace(raw)
	switch method {
	case protocol.MethodStart, protocol.MethodStop:
		// Extism plugins often return no bytes for an empty object.
		if len(raw) == 0 {
			raw = []byte(`{}`)
		}
		if len(raw) > p.limits.MaxOutput {
			return nil, fmt.Errorf("wasmhost: output is %d bytes, over the %d byte limit", len(raw), p.limits.MaxOutput)
		}
		if method == protocol.MethodStart {
			var result protocol.StartResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return nil, fmt.Errorf("wasmhost: start result: %w", err)
			}
		} else {
			var result protocol.StopResult
			if err := json.Unmarshal(raw, &result); err != nil {
				return nil, fmt.Errorf("wasmhost: stop result: %w", err)
			}
		}
	case protocol.MethodUI:
		if len(raw) > p.limits.MaxOutput {
			return nil, fmt.Errorf("wasmhost: output is %d bytes, over the %d byte limit", len(raw), p.limits.MaxOutput)
		}
		var result protocol.UIResult
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("wasmhost: ui result: %w", err)
		}
	case protocol.MethodMerge:
		if len(raw) > p.limits.MaxOutput {
			return nil, fmt.Errorf("wasmhost: output is %d bytes, over the %d byte limit", len(raw), p.limits.MaxOutput)
		}
		var result protocol.MergeResult
		if err := json.Unmarshal(raw, &result); err != nil {
			return nil, fmt.Errorf("wasmhost: merge result: %w", err)
		}
	default:
		return nil, fmt.Errorf("wasmhost: method %q is not start, stop, ui, or merge", method)
	}
	return json.RawMessage(bytes.Clone(raw)), nil
}

func (p *Plugin) exec(ctx context.Context, name string, input []byte) ([]byte, error) {
	if len(input) > p.limits.MaxInput {
		return nil, fmt.Errorf("wasmhost: input is %d bytes, over the %d byte limit", len(input), p.limits.MaxInput)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if p.mod == nil {
		return nil, errors.New("wasmhost: plugin is not instantiated")
	}
	fn := p.mod.ExportedFunction(name)
	if fn == nil {
		return nil, fmt.Errorf("wasmhost: plugin does not export %s", name)
	}
	if err := p.setInput(ctx, input); err != nil {
		return nil, err
	}
	res, err := fn.Call(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("wasmhost: %s stopped: %w", name, ctx.Err())
		}
		return nil, fmt.Errorf("wasmhost: %s: %w", name, err)
	}
	msg, err := p.errorText(ctx)
	if err != nil {
		return nil, err
	}
	if len(res) > 0 && res[0] != 0 {
		if msg == "" {
			msg = fmt.Sprintf("plugin returned %d", res[0])
		}
		return nil, fmt.Errorf("wasmhost: %s: %s", name, msg)
	}
	if msg != "" {
		return nil, fmt.Errorf("wasmhost: %s: %s", name, msg)
	}
	return p.readOutput(ctx)
}

func (p *Plugin) open(ctx context.Context, wasmBytes []byte) error {
	cfg := wazero.NewRuntimeConfigCompiler().
		WithCloseOnContextDone(true).
		WithMemoryLimitPages(p.limits.MaxPages).
		WithCompilationCache(sharedCache())
	p.rt = wazero.NewRuntimeWithConfig(ctx, cfg)

	// WASI is linked because the Go and TypeScript PDKs import it.
	// No directory is preopened, no socket is listening, and stdio is
	// discarded. clock_time_get stays on wazero's fake clock, which does
	// not read the host clock and does not sleep.
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, p.rt); err != nil {
		return fmt.Errorf("wasmhost: wasi: %w", err)
	}
	if err := p.instantiateEnv(ctx); err != nil {
		return err
	}
	if err := p.instantiateUser(ctx); err != nil {
		return err
	}

	kernel, err := compileCached(ctx, p.rt, kernelWasm)
	if err != nil {
		return fmt.Errorf("wasmhost: compile kernel: %w", err)
	}
	p.kernel, err = p.rt.InstantiateModule(ctx, kernel, wazero.NewModuleConfig().WithName("cv-kernel"))
	if err != nil {
		return fmt.Errorf("wasmhost: kernel: %w", err)
	}

	compiled, err := compileCached(ctx, p.rt, wasmBytes)
	if err != nil {
		return fmt.Errorf("wasmhost: compile plugin: %w", err)
	}
	guest := wazero.NewModuleConfig().
		WithName("cv-plugin").
		WithStartFunctions().
		WithStdin(bytes.NewReader(nil)).
		WithStdout(io.Discard).
		WithStderr(io.Discard)
	p.mod, err = p.rt.InstantiateModule(ctx, compiled, guest)
	if err != nil {
		return fmt.Errorf("wasmhost: instantiate: %w", err)
	}
	if init := p.mod.ExportedFunction("_initialize"); init != nil {
		if _, err := init.Call(ctx); err != nil {
			return fmt.Errorf("wasmhost: _initialize: %w", err)
		}
	}
	return nil
}

func (p *Plugin) setInput(ctx context.Context, data []byte) error {
	if _, err := p.callKernel(ctx, "reset"); err != nil {
		return err
	}
	ptr, err := p.writeRegion(ctx, data)
	if err != nil {
		return err
	}
	_, err = p.callKernel(ctx, "input_set", ptr, uint64(len(data)))
	return err
}

func (p *Plugin) readOutput(ctx context.Context) ([]byte, error) {
	off, err := p.callKernel(ctx, "output_offset")
	if err != nil {
		return nil, err
	}
	ln, err := p.callKernel(ctx, "output_length")
	if err != nil {
		return nil, err
	}
	if len(off) != 1 || len(ln) != 1 {
		return nil, errors.New("wasmhost: kernel output is unavailable")
	}
	if ln[0] == 0 {
		return []byte{}, nil
	}
	if ln[0] > uint64(p.limits.MaxOutput) {
		return nil, fmt.Errorf("wasmhost: output is %d bytes, over the %d byte limit", ln[0], p.limits.MaxOutput)
	}
	if off[0] == 0 {
		return nil, errors.New("wasmhost: output pointer is null")
	}
	return p.readRegion(ctx, off[0], p.limits.MaxOutput)
}

func (p *Plugin) errorText(ctx context.Context) (string, error) {
	out, err := p.callKernel(ctx, "error_get")
	if err != nil {
		return "", err
	}
	if len(out) != 1 || out[0] == 0 {
		return "", nil
	}
	buf, err := p.readRegion(ctx, out[0], p.limits.MaxOutput)
	if err != nil {
		return "", err
	}
	return string(buf), nil
}

func (p *Plugin) callKernel(ctx context.Context, name string, args ...uint64) ([]uint64, error) {
	if p.kernel == nil {
		return nil, errors.New("wasmhost: kernel is not instantiated")
	}
	fn := p.kernel.ExportedFunction(name)
	if fn == nil {
		return nil, fmt.Errorf("wasmhost: kernel does not export %s", name)
	}
	out, err := fn.Call(ctx, args...)
	if err != nil {
		return nil, fmt.Errorf("wasmhost: kernel %s: %w", name, err)
	}
	return out, nil
}

func (p *Plugin) mustKernel(ctx context.Context, name string, args ...uint64) uint64 {
	out, err := p.callKernel(ctx, name, args...)
	if err != nil {
		trap(err)
	}
	if len(out) != 1 {
		trap(fmt.Errorf("wasmhost: kernel %s returned no result", name))
	}
	return out[0]
}

func (p *Plugin) mustKernelVoid(ctx context.Context, name string, args ...uint64) {
	if _, err := p.callKernel(ctx, name, args...); err != nil {
		trap(err)
	}
}

// bounds reports whether [off, off+n) sits inside the kernel memory.
// Extism's load and store of a wild offset return zero instead of trapping.
func (p *Plugin) bounds(off, n uint64) error {
	mem := p.kernel.Memory()
	if mem == nil {
		return errors.New("wasmhost: kernel memory is unavailable")
	}
	size := uint64(mem.Size())
	if n == 0 {
		return nil
	}
	if off >= size || n > size-off {
		return fmt.Errorf("wasmhost: pointer %d length %d is outside kernel memory", off, n)
	}
	return nil
}

func (p *Plugin) regionLen(ctx context.Context, off uint64) (uint64, error) {
	if off == 0 {
		return 0, errors.New("wasmhost: pointer is null")
	}
	out, err := p.callKernel(ctx, "length", off)
	if err != nil {
		return 0, err
	}
	if len(out) != 1 {
		return 0, errors.New("wasmhost: kernel length returned no result")
	}
	return out[0], nil
}

func (p *Plugin) readRegion(ctx context.Context, off uint64, max int) ([]byte, error) {
	n, err := p.regionLen(ctx, off)
	if err != nil {
		return nil, err
	}
	memCap := uint64(p.limits.MaxPages) * uint64(PageSize)
	if n > memCap {
		return nil, fmt.Errorf("wasmhost: pointer length %d is outside kernel memory", n)
	}
	if max < 0 || n > uint64(max) {
		return nil, fmt.Errorf("wasmhost: pointer length %d is over the %d byte limit", n, max)
	}
	if n == 0 {
		return []byte{}, nil
	}
	if off > math.MaxUint32 || n > math.MaxUint32 {
		return nil, fmt.Errorf("wasmhost: pointer %d length %d is out of range", off, n)
	}
	mem := p.kernel.Memory()
	if mem == nil {
		return nil, errors.New("wasmhost: kernel memory is unavailable")
	}
	buf, ok := mem.Read(uint32(off), uint32(n))
	if !ok {
		return nil, fmt.Errorf("wasmhost: pointer %d length %d is outside kernel memory", off, n)
	}
	return bytes.Clone(buf), nil
}

func (p *Plugin) writeRegion(ctx context.Context, data []byte) (uint64, error) {
	out, err := p.callKernel(ctx, "alloc", uint64(len(data)))
	if err != nil {
		return 0, err
	}
	if len(out) != 1 {
		return 0, errors.New("wasmhost: kernel alloc returned no result")
	}
	ptr := out[0]
	if len(data) == 0 {
		return ptr, nil
	}
	if ptr == 0 || ptr > math.MaxUint32 {
		return 0, errors.New("wasmhost: kernel alloc pointer is out of range")
	}
	mem := p.kernel.Memory()
	if mem == nil {
		return 0, errors.New("wasmhost: kernel memory is unavailable")
	}
	if !mem.Write(uint32(ptr), data) {
		return 0, fmt.Errorf("wasmhost: kernel write of %d bytes failed", len(data))
	}
	return ptr, nil
}

func (p *Plugin) getVar(key string) ([]byte, bool) {
	p.varsMu.Lock()
	defer p.varsMu.Unlock()
	val, ok := p.vars[key]
	if !ok {
		return nil, false
	}
	return bytes.Clone(val), true
}

func (p *Plugin) putVar(key string, val []byte) error {
	if len(val) > p.limits.MaxInput {
		return fmt.Errorf("wasmhost: var is %d bytes, over the %d byte limit", len(val), p.limits.MaxInput)
	}
	if len(key) > MaxVarKey {
		return fmt.Errorf("wasmhost: var name is %d bytes, over the %d byte limit", len(key), MaxVarKey)
	}
	budget := int64(p.limits.MaxPages) * int64(PageSize)
	p.varsMu.Lock()
	defer p.varsMu.Unlock()
	// A value costs its name and its bytes: names alone must not grow
	// without bound either.
	prev, had := p.vars[key]
	next := p.varBytes - int64(len(prev)) + int64(len(val))
	if !had {
		if len(p.vars) >= MaxVars {
			return fmt.Errorf("wasmhost: the plugin keeps %d values, the limit", MaxVars)
		}
		next += int64(len(key))
	}
	if next > budget {
		return fmt.Errorf("wasmhost: vars are %d bytes, over the %d byte limit", next, budget)
	}
	p.vars[key] = bytes.Clone(val)
	p.varBytes = next
	return nil
}

func (p *Plugin) deleteVar(key string) {
	p.varsMu.Lock()
	defer p.varsMu.Unlock()
	prev, ok := p.vars[key]
	if !ok {
		return
	}
	p.varBytes -= int64(len(key)) + int64(len(prev))
	delete(p.vars, key)
}
