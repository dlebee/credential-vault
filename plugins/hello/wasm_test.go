package hello_test

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/components"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestPluginWasm(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)

	var mu sync.Mutex
	var daemonCalls int
	var audits []string
	var logs []string

	host := func(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
		msg, err := protocol.Decode(req)
		if err != nil {
			return nil, err
		}
		switch msg.Kind() {
		case protocol.KindNotification:
			note, err := msg.Notification()
			if err != nil {
				return nil, err
			}
			mu.Lock()
			defer mu.Unlock()
			switch note.Method {
			case protocol.MethodAudit:
				params, err := note.DecodeAudit()
				if err != nil {
					return nil, err
				}
				audits = append(audits, params.Event)
			case protocol.MethodLog:
				params, err := note.DecodeLog()
				if err != nil {
					return nil, err
				}
				logs = append(logs, string(params.Level)+":"+params.Message)
			default:
				return nil, errUnexpected("notification", note.Method)
			}
			return nil, nil
		case protocol.KindRequest:
			got, err := msg.Request()
			if err != nil {
				return nil, err
			}
			if got.Method != protocol.MethodDaemon {
				return nil, errUnexpected("request", got.Method)
			}
			params, err := got.DecodeDaemon()
			if err != nil {
				return nil, err
			}
			if params.Daemon != "hellod" || (params.Call.Method != "ping" && params.Call.Method != "check") {
				return nil, errUnexpected("daemon call", params.Daemon+" "+params.Call.Method)
			}
			mu.Lock()
			daemonCalls++
			mu.Unlock()
			var result []byte
			if params.Call.Method == "check" {
				result, err = json.Marshal(map[string]any{"started": true})
			} else {
				result, err = json.Marshal(map[string]any{
					"pong":  true,
					"vault": "prod",
					"time":  "2026-12-18T15:04:05Z",
				})
			}
			if err != nil {
				return nil, err
			}
			resp, err := protocol.NewResult(got.ID, json.RawMessage(result))
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		default:
			return nil, errUnexpected("message", string(msg.Kind()))
		}
	}

	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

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
		t.Fatal(err)
	}
	got, err := p.Call(context.Background(), protocol.MethodStart, start)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	if string(got) != "{}" {
		t.Fatalf("start result %s", got)
	}

	mu.Lock()
	if daemonCalls != 1 {
		t.Fatalf("start daemon calls %d, want 1", daemonCalls)
	}
	mu.Unlock()

	open, err := json.Marshal(protocol.UIParams{Kind: protocol.UIOpen})
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatalf("ui open: %v", err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("ui tree: %v\n%s", err, view)
	}
	assertHelloView(t, view, "ready", "pong from prod at 2026-12-18T15:04:05Z")

	click, err := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatalf("ui click: %v", err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("click tree: %v\n%s", err, view)
	}
	assertHelloView(t, view, "warning", "checking hellod")

	mu.Lock()
	if daemonCalls != 2 {
		t.Fatalf("after click daemon calls %d, want 2", daemonCalls)
	}
	if len(audits) != 1 || audits[0] != "pinged" {
		t.Fatalf("audits %v", audits)
	}
	if len(logs) != 1 {
		t.Fatalf("logs %v", logs)
	}
	mu.Unlock()

	note, err := json.Marshal(protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "checkDone",
		Params: json.RawMessage(`{"pong":true,"vault":"prod","time":"2026-12-18T15:04:05Z"}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, note)
	if err != nil {
		t.Fatalf("ui notify: %v", err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("notify tree: %v\n%s", err, view)
	}
	assertHelloView(t, view, "ready", "pong from prod at 2026-12-18T15:04:05Z")

	merge, err := json.Marshal(protocol.MergeParams{Files: map[string]string{
		"prod": "aGVsbG8gZnJvbSBwcm9kCg==",
	}})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := p.Call(context.Background(), protocol.MethodMerge, merge)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if string(merged) != `{"contentBase64":"aGVsbG8gZnJvbSBwcm9kCg=="}` {
		t.Fatalf("merge result %s", merged)
	}

	stop, err := p.Call(context.Background(), protocol.MethodStop, json.RawMessage(`{}`))
	if err != nil {
		t.Fatalf("stop: %v", err)
	}
	if string(stop) != "{}" {
		t.Fatalf("stop result %s", stop)
	}
}

func requireWasip1(t *testing.T) {
	t.Helper()
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	if err != nil {
		t.Skipf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
	}
	if !strings.Contains(string(out), "wasip1/wasm") {
		t.Skip("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
	}
}

func buildPluginWasm(t *testing.T) []byte {
	t.Helper()
	out := filepath.Join(t.TempDir(), "plugin.wasm")
	cmd := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", out, ".")
	cmd.Dir = filepath.Join(moduleRoot(t), "wasm")
	cmd.Env = append(os.Environ(),
		"GOOS=wasip1",
		"GOARCH=wasm",
		"CGO_ENABLED=0",
	)
	log, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build plugin.wasm: %v\n%s", err, log)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 4 || string(b[:4]) != "\x00asm" {
		t.Fatalf("plugin.wasm is not wasm (%d bytes)", len(b))
	}
	return b
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}

func assertHelloView(t *testing.T, raw json.RawMessage, level, status string) {
	t.Helper()
	var tree struct {
		Stack []map[string]json.RawMessage `json:"stack"`
	}
	if err := json.Unmarshal(raw, &tree); err != nil {
		t.Fatal(err)
	}
	if len(tree.Stack) < 4 {
		t.Fatalf("stack len %d", len(tree.Stack))
	}
	var st struct {
		Level string `json:"level"`
		Text  string `json:"text"`
	}
	if err := json.Unmarshal(tree.Stack[0]["status"], &st); err != nil {
		t.Fatalf("status: %v", err)
	}
	if st.Level != level || st.Text != status {
		t.Fatalf("status %+v, want %s %q", st, level, status)
	}
	var heading struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(tree.Stack[1]["heading"], &heading); err != nil {
		t.Fatalf("heading: %v", err)
	}
	if heading.Value != "Hello" {
		t.Fatalf("heading %q", heading.Value)
	}
	var copy struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(tree.Stack[2]["copyLine"], &copy); err != nil {
		t.Fatalf("copyLine: %v", err)
	}
	wantCurl := "curl --cacert /tmp/ca.pem --cert /tmp/c.pem --key /tmp/k.pem https://127.0.0.1:41020/"
	if copy.Value != wantCurl {
		t.Fatalf("curl %q", copy.Value)
	}
	var button struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	if err := json.Unmarshal(tree.Stack[3]["button"], &button); err != nil {
		t.Fatalf("button: %v", err)
	}
	if button.ID != "check" || button.Label != "Check again" {
		t.Fatalf("button %+v", button)
	}
}

type unexpected string

func (e unexpected) Error() string { return string(e) }

func errUnexpected(kind, value string) error {
	return unexpected("unexpected " + kind + " " + value)
}
