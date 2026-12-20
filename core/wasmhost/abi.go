package wasmhost

import (
	"context"
	"errors"
	"fmt"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// trap fails the guest call that is on the stack. wazero v1.9 has no
// error result on a host function. It recovers this panic and returns it
// from the guest Call, so the process keeps running.
func trap(err error) {
	if err == nil {
		err = errors.New("wasmhost: plugin trapped")
	}
	panic(err)
}

func (p *Plugin) instantiateEnv(ctx context.Context) error {
	b := p.rt.NewHostModuleBuilder("extism:host/env")
	export := func(name string, fn any) {
		b.NewFunctionBuilder().WithFunc(fn).Export(name)
	}

	export("alloc", func(ctx context.Context, size uint64) uint64 {
		return p.mustKernel(ctx, "alloc", size)
	})
	export("free", func(ctx context.Context, off uint64) {
		if off == 0 {
			return
		}
		p.mustKernelVoid(ctx, "free", off)
	})
	export("length", func(ctx context.Context, off uint64) uint64 {
		return p.mustKernel(ctx, "length", off)
	})
	export("length_unsafe", func(ctx context.Context, off uint64) uint64 {
		return p.mustKernel(ctx, "length_unsafe", off)
	})
	export("load_u8", func(ctx context.Context, off uint64) uint32 {
		if err := p.bounds(off, 1); err != nil {
			trap(err)
		}
		return uint32(p.mustKernel(ctx, "load_u8", off))
	})
	export("load_u64", func(ctx context.Context, off uint64) uint64 {
		if err := p.bounds(off, 8); err != nil {
			trap(err)
		}
		return p.mustKernel(ctx, "load_u64", off)
	})
	export("store_u8", func(ctx context.Context, off uint64, val uint32) {
		if err := p.bounds(off, 1); err != nil {
			trap(err)
		}
		p.mustKernelVoid(ctx, "store_u8", off, uint64(val))
	})
	export("store_u64", func(ctx context.Context, off, val uint64) {
		if err := p.bounds(off, 8); err != nil {
			trap(err)
		}
		p.mustKernelVoid(ctx, "store_u64", off, val)
	})
	export("input_length", func(ctx context.Context) uint64 {
		return p.mustKernel(ctx, "input_length")
	})
	export("input_load_u8", func(ctx context.Context, off uint64) uint32 {
		return uint32(p.mustKernel(ctx, "input_load_u8", off))
	})
	export("input_load_u64", func(ctx context.Context, off uint64) uint64 {
		return p.mustKernel(ctx, "input_load_u64", off)
	})
	export("output_set", func(ctx context.Context, off, n uint64) {
		p.mustKernelVoid(ctx, "output_set", off, n)
	})
	export("error_set", func(ctx context.Context, off uint64) {
		p.mustKernelVoid(ctx, "error_set", off)
	})

	export("var_get", p.hostVarGet)
	export("var_set", p.hostVarSet)
	export("config_get", func(context.Context, uint64) uint64 { return 0 })
	// 4 is Extism's error level, so a plugin that checks the level stays quiet.
	export("get_log_level", func(context.Context) int32 { return 4 })
	for _, name := range []string{"log_trace", "log_debug", "log_info", "log_warn", "log_error"} {
		export(name, p.hostLog)
	}
	export("http_request", func(context.Context, uint64, uint64) uint64 {
		trap(errors.New("wasmhost: HTTP is disabled"))
		return 0
	})
	export("http_status_code", func(context.Context) int32 { return 0 })
	export("http_headers", func(context.Context) uint64 { return 0 })

	if _, err := b.Instantiate(ctx); err != nil {
		return fmt.Errorf("wasmhost: extism env: %w", err)
	}
	return nil
}

func (p *Plugin) instantiateUser(ctx context.Context) error {
	b := p.rt.NewHostModuleBuilder("extism:host/user")
	b.NewFunctionBuilder().WithFunc(p.hostCV).Export("cv")
	if _, err := b.Instantiate(ctx); err != nil {
		return fmt.Errorf("wasmhost: extism user: %w", err)
	}
	return nil
}

func (p *Plugin) hostCV(ctx context.Context, off uint64) uint64 {
	ptr, err := p.answer(ctx, off)
	if err != nil {
		trap(err)
	}
	return ptr
}

func (p *Plugin) answer(ctx context.Context, off uint64) (uint64, error) {
	if off == 0 {
		return 0, errors.New("wasmhost: host call pointer is null")
	}
	req, err := p.readRegion(ctx, off, p.limits.MaxInput)
	if err != nil {
		return 0, fmt.Errorf("wasmhost: host request: %w", err)
	}
	msg, err := protocol.Decode(req)
	if err != nil {
		return 0, fmt.Errorf("wasmhost: host request: %w", err)
	}
	switch msg.Kind() {
	case protocol.KindRequest, protocol.KindNotification:
	default:
		return 0, errors.New("wasmhost: host call must be a request or a notification")
	}
	if p.limits.Host == nil {
		return 0, errors.New("wasmhost: no host handler")
	}
	reply, err := p.limits.Host(ctx, req)
	if err != nil {
		return 0, fmt.Errorf("wasmhost: host: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if msg.Kind() == protocol.KindNotification {
		if len(reply) != 0 {
			return 0, errors.New("wasmhost: host returned a reply to a notification")
		}
		return 0, nil
	}
	if len(reply) == 0 {
		return 0, errors.New("wasmhost: host returned no reply")
	}
	if len(reply) > p.limits.MaxOutput {
		return 0, fmt.Errorf("wasmhost: host reply is %d bytes, over the %d byte limit", len(reply), p.limits.MaxOutput)
	}
	decoded, err := protocol.Decode(reply)
	if err != nil {
		return 0, fmt.Errorf("wasmhost: host reply: %w", err)
	}
	if decoded.Kind() != protocol.KindResponse {
		return 0, errors.New("wasmhost: host reply must be a response")
	}
	noteHostReply(msg, reply)
	return p.writeRegion(ctx, append([]byte(nil), reply...))
}

func (p *Plugin) hostVarGet(ctx context.Context, keyOff uint64) uint64 {
	key, err := p.readRegion(ctx, keyOff, p.limits.MaxInput)
	if err != nil {
		trap(fmt.Errorf("wasmhost: var key: %w", err))
	}
	p.mustKernelVoid(ctx, "free", keyOff)
	val, ok := p.getVar(string(key))
	if !ok {
		return 0
	}
	ptr, err := p.writeRegion(ctx, val)
	if err != nil {
		trap(err)
	}
	return ptr
}

func (p *Plugin) hostVarSet(ctx context.Context, keyOff, valOff uint64) {
	key, err := p.readRegion(ctx, keyOff, p.limits.MaxInput)
	if err != nil {
		trap(fmt.Errorf("wasmhost: var key: %w", err))
	}
	p.mustKernelVoid(ctx, "free", keyOff)
	if valOff == 0 {
		p.deleteVar(string(key))
		return
	}
	val, err := p.readRegion(ctx, valOff, p.limits.MaxInput)
	if err != nil {
		trap(fmt.Errorf("wasmhost: var value: %w", err))
	}
	p.mustKernelVoid(ctx, "free", valOff)
	if err := p.putVar(string(key), val); err != nil {
		trap(err)
	}
}

func (p *Plugin) hostLog(ctx context.Context, off uint64) {
	if off == 0 {
		return
	}
	n, err := p.regionLen(ctx, off)
	if err != nil {
		trap(err)
	}
	if n > uint64(p.limits.MaxInput) {
		trap(fmt.Errorf("wasmhost: log is %d bytes, over the %d byte limit", n, p.limits.MaxInput))
	}
	p.mustKernelVoid(ctx, "free", off)
}
