package wasmhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const curlLine = "curl --cacert /tmp/ca.pem --cert /tmp/c.pem --key /tmp/k.pem https://127.0.0.1:41020/status"

var hellodReply = json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{"text":"hellod is up"}}`)

func readWasm(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 4 || string(b[:4]) != "\x00asm" {
		t.Fatalf("%s is not wasm (%d bytes)", name, len(b))
	}
	return b
}

func loadPlugin(t *testing.T, wasm []byte, lim Limits) *Plugin {
	t.Helper()
	p, err := Load(context.Background(), wasm, lim)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	return p
}

func startParams(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"api": {
				Address: "https://127.0.0.1:41020",
				CA:      "/tmp/ca.pem",
				Cert:    "/tmp/c.pem",
				Key:     "/tmp/k.pem",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func uiParams(t *testing.T, kind protocol.UIKind, id string) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(protocol.UIParams{Kind: kind, ID: id})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func helloRound(wasm []byte) error {
	var calls int
	var last []byte
	p, err := Load(context.Background(), wasm, Limits{
		Host: func(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
			calls++
			last = bytes.Clone(req)
			msg, err := protocol.Decode(req)
			if err != nil {
				return nil, err
			}
			got, err := msg.Request()
			if err != nil {
				return nil, err
			}
			if got.Method != protocol.MethodDaemon {
				return nil, fmt.Errorf("method %s", got.Method)
			}
			return hellodReply, nil
		},
	})
	if err != nil {
		return fmt.Errorf("load: %w", err)
	}
	defer p.Close()

	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"api": {
				Address: "https://127.0.0.1:41020",
				CA:      "/tmp/ca.pem",
				Cert:    "/tmp/c.pem",
				Key:     "/tmp/k.pem",
			},
		},
	})
	if err != nil {
		return err
	}
	open, err := json.Marshal(protocol.UIParams{Kind: protocol.UIOpen})
	if err != nil {
		return err
	}
	click, err := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
	if err != nil {
		return err
	}

	got, err := p.Call(context.Background(), protocol.MethodStart, start)
	if err != nil {
		return fmt.Errorf("start: %w", err)
	}
	if string(got) != "{}" {
		return fmt.Errorf("start result %s", got)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		return fmt.Errorf("ui open: %w", err)
	}
	title, status, ready, curl := parseView(view)
	if title != "Hello" || !ready || status != "ready" {
		return fmt.Errorf("open view title=%q status=%q ready=%v", title, status, ready)
	}
	if curl != curlLine {
		return fmt.Errorf("curl %q", curl)
	}
	if calls != 0 {
		return fmt.Errorf("cv calls on open: %d", calls)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		return fmt.Errorf("ui click: %w", err)
	}
	_, status, ready, curl = parseView(view)
	if !ready || status != "hellod is up" || curl != curlLine {
		return fmt.Errorf("click status=%q ready=%v curl=%q", status, ready, curl)
	}
	if calls != 1 {
		return fmt.Errorf("cv calls %d", calls)
	}
	if !bytes.Contains(last, []byte(`"daemon":"hellod"`)) {
		return fmt.Errorf("cv request %s", last)
	}
	return nil
}

func parseView(raw json.RawMessage) (title, status string, ready bool, curl string) {
	var view struct {
		Title  string `json:"title"`
		Status struct {
			Ready bool   `json:"ready"`
			Text  string `json:"text"`
		} `json:"status"`
		Blocks []map[string]json.RawMessage `json:"blocks"`
	}
	if err := json.Unmarshal(raw, &view); err != nil {
		return "", "", false, ""
	}
	for _, block := range view.Blocks {
		encoded, ok := block["copyLine"]
		if !ok {
			continue
		}
		var line struct {
			Text string `json:"text"`
		}
		if err := json.Unmarshal(encoded, &line); err != nil {
			continue
		}
		curl = line.Text
	}
	return view.Title, view.Status.Text, view.Status.Ready, curl
}

func TestHelloRoundTrip(t *testing.T) {
	if _, err := protocol.Decode(hellodReply); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"hello-rust.wasm", "hello-go.wasm", "hello-ts.wasm"} {
		t.Run(name, func(t *testing.T) {
			if err := helloRound(readWasm(t, name)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestInstancesAreSeparate(t *testing.T) {
	wasm := readWasm(t, "hello-rust.wasm")
	a := loadPlugin(t, wasm, Limits{Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
		return hellodReply, nil
	}})
	b := loadPlugin(t, wasm, Limits{})
	if _, err := a.Call(context.Background(), protocol.MethodStart, startParams(t)); err != nil {
		t.Fatal(err)
	}
	open := uiParams(t, protocol.UIOpen, "")
	got, err := a.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, curl := parseView(got); curl != curlLine {
		t.Fatalf("instance A curl %q", curl)
	}
	got, err = b.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, curl := parseView(got); strings.Contains(curl, "127.0.0.1") {
		t.Fatalf("instance B saw A's var: %q", curl)
	}
}

func TestConcurrentInstances(t *testing.T) {
	wasm := readWasm(t, "hello-rust.wasm")
	const n = 4
	errc := make(chan error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errc <- helloRound(wasm)
		}()
	}
	wg.Wait()
	close(errc)
	for err := range errc {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestCallOverlap(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	var once sync.Once
	p := loadPlugin(t, readWasm(t, "hello-rust.wasm"), Limits{
		Host: func(context.Context, json.RawMessage) (json.RawMessage, error) {
			once.Do(func() { close(started) })
			<-release
			return hellodReply, nil
		},
	})
	if _, err := p.Call(context.Background(), protocol.MethodStart, startParams(t)); err != nil {
		t.Fatal(err)
	}
	click := uiParams(t, protocol.UIClick, "check")
	done := make(chan error, 1)
	go func() {
		_, err := p.Call(context.Background(), protocol.MethodUI, click)
		done <- err
	}()
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("host handler was not called")
	}
	_, err := p.Call(context.Background(), protocol.MethodUI, uiParams(t, protocol.UIOpen, ""))
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("overlap: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestCallRejects(t *testing.T) {
	p := loadPlugin(t, wasmStartNop(1), Limits{})
	start := startParams(t)
	tests := []struct {
		name   string
		method string
		params json.RawMessage
		want   string
	}{
		{name: "unknown method", method: "eval", params: start, want: "not start, stop, ui, or merge"},
		{name: "plugin method", method: protocol.MethodDaemon, params: start, want: "not start, stop, ui, or merge"},
		{name: "bad ui", method: protocol.MethodUI, params: json.RawMessage(`{"kind":"nope"}`), want: "ui kind"},
		{name: "missing stop", method: protocol.MethodStop, params: nil, want: "does not export stop"},
		{name: "bad merge", method: protocol.MethodMerge, params: json.RawMessage(`{"files":{"PROD":"aGVsbG8="}}`), want: "not allowed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := p.Call(context.Background(), tt.method, tt.params)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	got, err := p.Call(context.Background(), protocol.MethodStart, start)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "{}" {
		t.Fatalf("empty start result %s", got)
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = p.Call(ctx, protocol.MethodStart, start)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled call: %v", err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("call after a cancelled one: %v", err)
	}
}

func TestClose(t *testing.T) {
	p := loadPlugin(t, wasmStartNop(1), Limits{})
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	_, err := p.Call(context.Background(), protocol.MethodStart, startParams(t))
	if err == nil || !strings.Contains(err.Error(), "closed") {
		t.Fatalf("call after close: %v", err)
	}
}

func TestLoadRejects(t *testing.T) {
	good := wasmStartNop(1)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	tests := []struct {
		name string
		ctx  context.Context
		wasm []byte
		lim  Limits
		want string
	}{
		{name: "empty", ctx: context.Background(), want: "empty"},
		{name: "not wasm", ctx: context.Background(), wasm: []byte("nope"), want: "compile plugin"},
		{name: "cancelled", ctx: ctx, wasm: good, want: "canceled"},
		{name: "negative", ctx: context.Background(), wasm: good, lim: Limits{MaxInput: -1}, want: "negative"},
		{name: "pages", ctx: context.Background(), wasm: good, lim: Limits{MaxPages: PageLimit + 1}, want: "page limit"},
		{name: "input cap", ctx: context.Background(), wasm: good, lim: Limits{MaxInput: protocol.MaxMessageBytes + 1}, want: "protocol limit"},
		{name: "too few pages", ctx: context.Background(), wasm: good, lim: Limits{MaxPages: 2}, want: "under the"},
		{name: "guest pages", ctx: context.Background(), wasm: wasmStartNop(20), lim: Limits{MaxPages: kernelPages}, want: "over limit"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(tt.ctx, tt.wasm, tt.lim)
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tt.want) {
				t.Fatalf("got %v", err)
			}
		})
	}
	p, err := Load(context.Background(), wasmStartNop(1), Limits{MaxPages: kernelPages})
	if err != nil {
		t.Fatal(err)
	}
	_ = p.Close()
}

func TestCompileCache(t *testing.T) {
	wasm := readWasm(t, "hello-rust.wasm")
	sum := sha256.Sum256(wasm)
	p := loadPlugin(t, wasm, Limits{MaxPages: 2048})
	if p.Sum() != sum {
		t.Fatalf("sum %x", p.Sum())
	}
	if !cacheHas(sum) {
		t.Fatal("compiled module was not recorded")
	}
	miss := cacheMisses()
	other := loadPlugin(t, wasm, Limits{MaxPages: 1024})
	if other.Sum() != sum {
		t.Fatal("sum changed")
	}
	if cacheMisses() != miss {
		t.Fatalf("second load compiled again: %d -> %d", miss, cacheMisses())
	}
	bad := bytes.Clone(wasm)
	bad[0] ^= 0xff
	if _, err := Load(context.Background(), bad, Limits{}); err == nil {
		t.Fatal("corrupt wasm loaded")
	}
	if cacheHas(sha256.Sum256(bad)) {
		t.Fatal("failed compile was cached")
	}
}

func TestSLEB(t *testing.T) {
	tests := []struct {
		v    int64
		want []byte
	}{
		{0, []byte{0x00}},
		{-1, []byte{0x7f}},
		{16, []byte{0x10}},
		{-16, []byte{0x70}},
	}
	for _, tt := range tests {
		if got := sleb(tt.v); !bytes.Equal(got, tt.want) {
			t.Fatalf("sleb(%d) = %x, want %x", tt.v, got, tt.want)
		}
	}
	if got := uleb(128); !bytes.Equal(got, []byte{0x80, 0x01}) {
		t.Fatalf("uleb(128) = %x", got)
	}
}
