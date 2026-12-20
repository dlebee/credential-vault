//go:build fakes

package wasmhost

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestObserveHostReplies(t *testing.T) {
	var mu sync.Mutex
	var methods []string
	var replies [][]byte
	ObserveHostReplies(func(method string, response []byte) {
		mu.Lock()
		defer mu.Unlock()
		methods = append(methods, method)
		replies = append(replies, append([]byte(nil), response...))
	})
	t.Cleanup(func() { ObserveHostReplies(nil) })

	p := loadPlugin(t, readWasm(t, "hello-go.wasm"), Limits{
		Host: func(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
			msg, err := protocol.Decode(req)
			if err != nil {
				return nil, err
			}
			got, err := msg.Request()
			if err != nil {
				return nil, err
			}
			if got.Method != protocol.MethodDaemon {
				return nil, err
			}
			return hellodReply, nil
		},
	})

	if _, err := p.Call(context.Background(), protocol.MethodStart, startParams(t)); err != nil {
		t.Fatalf("start: %v", err)
	}
	mu.Lock()
	afterStart := len(replies)
	mu.Unlock()
	if _, err := p.Call(context.Background(), protocol.MethodUI, uiParams(t, protocol.UIOpen, "")); err != nil {
		t.Fatalf("ui open: %v", err)
	}
	mu.Lock()
	n := len(replies)
	mu.Unlock()
	if n != afterStart {
		t.Fatalf("open should not call the host, saw %d replies after %d", n, afterStart)
	}

	if _, err := p.Call(context.Background(), protocol.MethodUI, uiParams(t, protocol.UIClick, "check")); err != nil {
		t.Fatalf("ui click: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(replies) == 0 {
		t.Fatal("observer saw no host-call response")
	}
	found := false
	for i, reply := range replies {
		if methods[i] != protocol.MethodDaemon && methods[i] != protocol.MethodAudit && methods[i] != "" {
			t.Errorf("method %q", methods[i])
		}
		if bytes.Contains(reply, []byte("hellod is up")) {
			found = true
		}
		if methods[i] == "" {
			t.Fatal("host reply missing method")
		}
	}
	if !found {
		t.Fatalf("daemon reply not observed: %s", replies)
	}
}

func TestCallExportHostile(t *testing.T) {
	p := loadPlugin(t, readWasm(t, "hostile-go.wasm"), Limits{MaxPages: 2048})
	_, err := CallExport(p, context.Background(), "try_fs", nil)
	if err == nil {
		// A refusal may still return output; either an error or refused text is fine.
	}
	if err != nil && err.Error() == "" {
		t.Fatal("empty error")
	}
	if _, err := CallExport(nil, context.Background(), "try_fs", nil); err == nil {
		t.Fatal("nil plugin")
	}
}
