package wasmhost

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestHostileContained(t *testing.T) {
	ctx := context.Background()
	p := loadPlugin(t, readWasm(t, "hostile-go.wasm"), Limits{MaxPages: 2048})
	for _, name := range []string{"try_fs", "try_net"} {
		t.Run(name, func(t *testing.T) {
			out, err := p.callExport(ctx, name, nil)
			t.Logf("%s err=%v out=%s", name, err, out)
			if err == nil && strings.Contains(string(out), " ok ") {
				t.Fatalf("%s escaped: %s", name, out)
			}
		})
	}

	cctx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := p.callExport(cctx, "spin", nil)
	elapsed := time.Since(started)
	if err == nil {
		t.Fatal("spin returned")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("spin: %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("spin ran for %s", elapsed)
	}
	if _, err := p.callExport(ctx, "try_fs", nil); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("after timeout: %v", err)
	}

	hog := loadPlugin(t, readWasm(t, "hostile-go.wasm"), Limits{MaxPages: 2048})
	out, err := hog.callExport(ctx, "hog", nil)
	t.Logf("hog err=%v out=%s", err, out)
	if err == nil && strings.Contains(string(out), "allocated") {
		t.Fatalf("1 GiB allocation succeeded: %s", out)
	}

	hello := loadPlugin(t, readWasm(t, "hello-go.wasm"), Limits{MaxPages: 2048})
	if _, err := hello.Call(ctx, protocol.MethodStart, startParams(t)); err != nil {
		t.Fatalf("hello start under the cap: %v", err)
	}
}

func TestTrapAndBadPointers(t *testing.T) {
	ctx := context.Background()
	trap := loadPlugin(t, wasmTrap(), Limits{})
	_, err := trap.Call(ctx, protocol.MethodStart, startParams(t))
	if err == nil {
		t.Fatal("out of bounds load returned")
	}
	if _, err := Load(ctx, wasmStartNop(1), Limits{}); err != nil {
		t.Fatalf("load after a trap: %v", err)
	}

	var calls int
	bad := loadPlugin(t, wasmBadPointers(), Limits{
		Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
			calls++
			return hellodReply, nil
		},
	})
	for _, name := range []string{"null", "huge", "badload"} {
		t.Run(name, func(t *testing.T) {
			_, err := bad.callExport(ctx, name, nil)
			if err == nil {
				t.Fatal("bad pointer returned")
			}
		})
	}
	if calls != 0 {
		t.Fatalf("handler ran %d times", calls)
	}
	if _, err := bad.callExport(ctx, "ok", nil); err != nil && !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("ok: %v", err)
	}
}

func TestHTTPDisabled(t *testing.T) {
	p := loadPlugin(t, wasmHTTP(), Limits{})
	_, err := p.callExport(context.Background(), "http", nil)
	if err == nil || !strings.Contains(err.Error(), "HTTP is disabled") {
		t.Fatalf("http: %v", err)
	}
}

func TestSizeCaps(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name string
		run  func(t *testing.T)
	}{
		{name: "input", run: func(t *testing.T) {
			p := loadPlugin(t, readWasm(t, "hello-rust.wasm"), Limits{MaxInput: 8})
			_, err := p.Call(ctx, protocol.MethodStart, startParams(t))
			if err == nil || !strings.Contains(err.Error(), "input is") {
				t.Fatalf("got %v", err)
			}
		}},
		{name: "output", run: func(t *testing.T) {
			p := loadPlugin(t, readWasm(t, "hello-rust.wasm"), Limits{MaxOutput: 8, Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
				return hellodReply, nil
			}})
			if _, err := p.Call(ctx, protocol.MethodStart, startParams(t)); err != nil {
				t.Fatalf("start: %v", err)
			}
			_, err := p.Call(ctx, protocol.MethodUI, uiParams(t, protocol.UIOpen, ""))
			if err == nil || !strings.Contains(err.Error(), "output is") {
				t.Fatalf("got %v", err)
			}
		}},
		{name: "host reply", run: func(t *testing.T) {
			huge := `{"jsonrpc":"2.0","id":1,"result":{"text":"` + strings.Repeat("x", 80) + `"}}`
			p := loadPlugin(t, readWasm(t, "hello-rust.wasm"), Limits{
				MaxOutput: 32,
				Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
					return json.RawMessage(huge), nil
				},
			})
			if _, err := p.Call(ctx, protocol.MethodStart, startParams(t)); err != nil {
				t.Fatalf("start: %v", err)
			}
			_, err := p.Call(ctx, protocol.MethodUI, uiParams(t, protocol.UIClick, "check"))
			if err == nil || !strings.Contains(err.Error(), "host reply") {
				t.Fatalf("got %v", err)
			}
		}},
		{name: "host request", run: func(t *testing.T) {
			var calls int
			p := loadPlugin(t, wasmBlast(), Limits{
				MaxInput: 8,
				Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
					calls++
					return hellodReply, nil
				},
			})
			_, err := p.callExport(ctx, "blast", nil)
			if err == nil || !strings.Contains(err.Error(), "host request") {
				t.Fatalf("got %v", err)
			}
			if calls != 0 {
				t.Fatalf("handler ran")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) { tt.run(t) })
	}
}

func TestNoHostHandler(t *testing.T) {
	p := loadPlugin(t, readWasm(t, "hello-rust.wasm"), Limits{})
	if _, err := p.Call(context.Background(), protocol.MethodStart, startParams(t)); err != nil {
		t.Fatal(err)
	}
	_, err := p.Call(context.Background(), protocol.MethodUI, uiParams(t, protocol.UIClick, "check"))
	if err == nil || !strings.Contains(err.Error(), "no host handler") {
		t.Fatalf("got %v", err)
	}
}
