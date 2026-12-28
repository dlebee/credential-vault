package githubcli_test

import (
	"context"
	"encoding/json"
	"fmt"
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

	host := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	start, err := json.Marshal(protocol.StartParams{Vault: "prod"})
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

	open := mustUI(t, protocol.UIParams{Kind: protocol.UIOpen})
	view := callUI(t, p, open)
	assertValid(t, view)
	assertContains(t, view, "Not signed in to GitHub")
	assertContains(t, view, "github-sign-in")

	host.setSignedOutWaiting()
	click := mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-in"})
	view = callUI(t, p, click)
	assertValid(t, view)
	assertContains(t, view, "LAB1-CODE")
	assertContains(t, view, "deviceCode")
	if host.calls["login"] != 1 {
		t.Fatalf("login calls %d", host.calls["login"])
	}

	host.setSignedInOne()
	view = callUI(t, p, open)
	assertValid(t, view)
	assertContains(t, view, "Signed in to GitHub as lab-user")
	assertContains(t, view, "github-refresh")

	host.setSignedInTwo()
	view = callUI(t, p, open)
	assertValid(t, view)
	assertContains(t, view, "octo-a")
	assertContains(t, view, "octo-b")
	assertContains(t, view, "Use this one")
	assertContains(t, view, "Sign out")
	assertContains(t, view, "Sign in to another account")
	assertContains(t, view, `"badge"`)
	if strings.Contains(string(view), "gho_") {
		t.Fatal("token in signed-in view")
	}

	sel := mustUI(t, protocol.UIParams{Kind: protocol.UISelect, ID: "github-accounts", Rows: []string{"octo-b"}})
	view = callUI(t, p, sel)
	assertValid(t, view)

	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-use"}))
	assertValid(t, view)
	if host.calls["switch"] != 1 {
		t.Fatalf("switch calls %d", host.calls["switch"])
	}
	if host.lastUser != "octo-b" {
		t.Fatalf("switch user %q", host.lastUser)
	}

	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"}))
	assertValid(t, view)

	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-out"}))
	assertValid(t, view)
	if host.calls["logout"] != 1 {
		t.Fatalf("logout calls %d", host.calls["logout"])
	}

	host.setSignedOutWaiting()
	_ = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-sign-in-another"}))
	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "github-cancel"}))
	assertValid(t, view)
	if host.calls["loginCancel"] != 1 {
		t.Fatalf("cancel calls %d", host.calls["loginCancel"])
	}

	merge, err := json.Marshal(protocol.MergeParams{Files: map[string]string{}})
	if err != nil {
		t.Fatal(err)
	}
	merged, err := p.Call(context.Background(), protocol.MethodMerge, merge)
	if err != nil {
		t.Fatalf("merge: %v", err)
	}
	if string(merged) != `{"contentBase64":""}` {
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

type fakeHost struct {
	mu       sync.Mutex
	status   map[string]any
	calls    map[string]int
	lastUser string
	store    map[string]string
	exports  map[string]string
	// switched is what the daemon was told about "gh in Terminal"; broken
	// is a store that cannot be read.
	switched []bool
	broken   bool
}

func newFakeHost() *fakeHost {
	h := &fakeHost{calls: map[string]int{}, store: map[string]string{}, exports: map[string]string{}}
	h.setSignedOut()
	return h
}

func (h *fakeHost) setSignedOut() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = map[string]any{
		"signedIn": false,
		"accounts": []any{},
		"login":    map[string]any{"state": "idle"},
	}
}

func (h *fakeHost) setSignedOutWaiting() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = map[string]any{
		"signedIn": false,
		"accounts": []any{},
		"login": map[string]any{
			"state": "waiting",
			"code":  "LAB1-CODE",
			"url":   "https://github.com/login/device",
		},
	}
}

func (h *fakeHost) setSignedInOne() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = map[string]any{
		"signedIn": true,
		"active":   "lab-user",
		"accounts": []any{
			map[string]any{"login": "lab-user", "host": "github.com", "active": true, "scopes": []string{"repo"}},
		},
		"login": map[string]any{"state": "idle"},
	}
}

func (h *fakeHost) setSignedInTwo() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.status = map[string]any{
		"signedIn": true,
		"active":   "octo-a",
		"accounts": []any{
			map[string]any{"login": "octo-a", "host": "github.com", "active": true, "scopes": []string{"repo", "read:org", "workflow"}},
			map[string]any{"login": "octo-b", "host": "github.com", "active": false, "scopes": []string{"repo"}},
		},
		"login": map[string]any{"state": "idle"},
	}
}

func (h *fakeHost) handle(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
	msg, err := protocol.Decode(req)
	if err != nil {
		return nil, err
	}
	switch msg.Kind() {
	case protocol.KindNotification:
		return nil, nil
	case protocol.KindRequest:
		got, err := msg.Request()
		if err != nil {
			return nil, err
		}
		switch got.Method {
		case protocol.MethodStore:
			sp, err := got.DecodeStore()
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			if h.broken {
				out, err := protocol.NewErrorResponse(got.ID, protocol.Error{Code: protocol.CodeInternalError, Message: "store file is too large"})
				if err != nil {
					return nil, err
				}
				return json.Marshal(out)
			}
			result := map[string]string{}
			switch sp.Op {
			case protocol.StoreGet:
				result["value"] = h.store[sp.Key]
			case protocol.StoreSet:
				h.store[sp.Key] = *sp.Value
			}
			out, err := protocol.NewResult(got.ID, result)
			if err != nil {
				return nil, err
			}
			return json.Marshal(out)
		case protocol.MethodExport:
			ep, err := got.DecodeExport()
			if err != nil {
				return nil, err
			}
			body, err := protocol.DecodeContent(ep.ContentBase64)
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.exports[ep.Name] = string(body)
			h.mu.Unlock()
			out, err := protocol.NewResult(got.ID, map[string]any{})
			if err != nil {
				return nil, err
			}
			return json.Marshal(out)
		}
		if got.Method != protocol.MethodDaemon {
			return nil, errUnexpected("request", got.Method)
		}
		params, err := got.DecodeDaemon()
		if err != nil {
			return nil, err
		}
		if params.Daemon != "cli" {
			return nil, errUnexpected("daemon", params.Daemon)
		}
		h.mu.Lock()
		h.calls[params.Call.Method]++
		if params.Call.Method == "macSwitch" {
			var p struct {
				On bool `json:"on"`
			}
			_ = json.Unmarshal(params.Call.Params, &p)
			h.switched = append(h.switched, p.On)
		}
		if params.Call.Method == "switch" || params.Call.Method == "logout" {
			var p struct {
				User string `json:"user"`
			}
			_ = json.Unmarshal(params.Call.Params, &p)
			h.lastUser = p.User
			if params.Call.Method == "switch" && p.User != "" {
				h.status["active"] = p.User
			}
		}
		if params.Call.Method == "loginCancel" {
			h.status = map[string]any{
				"signedIn": false,
				"accounts": []any{},
				"login":    map[string]any{"state": "idle"},
			}
		}
		result := h.status
		if params.Call.Method == "login" {
			result = map[string]any{"login": h.status["login"]}
		}
		h.mu.Unlock()
		raw, err := json.Marshal(result)
		if err != nil {
			return nil, err
		}
		resp, err := protocol.NewResult(got.ID, json.RawMessage(raw))
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	default:
		return nil, errUnexpected("message", string(msg.Kind()))
	}
}

func callUI(t *testing.T, p *wasmhost.Plugin, params json.RawMessage) json.RawMessage {
	t.Helper()
	view, err := p.Call(context.Background(), protocol.MethodUI, params)
	if err != nil {
		t.Fatalf("ui: %v", err)
	}
	return view
}

func mustUI(t *testing.T, ev protocol.UIParams) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertValid(t *testing.T, view json.RawMessage) {
	t.Helper()
	if err := components.Validate(view); err != nil {
		t.Fatalf("ui tree: %v\n%s", err, view)
	}
}

func assertContains(t *testing.T, view json.RawMessage, want string) {
	t.Helper()
	if !strings.Contains(string(view), want) {
		t.Fatalf("view missing %q:\n%s", want, view)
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

type unexpected string

func (e unexpected) Error() string { return string(e) }

func errUnexpected(kind, value string) error {
	return unexpected("unexpected " + kind + " " + value)
}

// The "gh in Terminal" switch: off writes empty gh files (the app then
// leaves gh on your own login) and is remembered; on writes them back.
func TestGhOnMacSwitch(t *testing.T) {
	requireWasip1(t)
	host := newFakeHost()
	host.setSignedInOne()
	p, err := wasmhost.Load(context.Background(), buildPluginWasm(t), wasmhost.Limits{Host: host.handle})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	start, _ := json.Marshal(protocol.StartParams{Vault: "prod", Channels: map[string]protocol.Channel{"api": {Address: "/tmp/cv/api.sock"}}})
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatal(err)
	}
	view := callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIOpen}))
	assertValid(t, view)
	assertContains(t, view, `"id":"gh-on-mac"`)
	assertContains(t, view, `"value":true`)
	if !strings.Contains(host.exports["gh/prod/config.yml"], "http_unix_socket") {
		t.Fatalf("config.yml %q", host.exports["gh/prod/config.yml"])
	}
	off := false
	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIToggle, ID: "gh-on-mac", On: &off}))
	assertValid(t, view)
	assertContains(t, view, `"value":false`)
	if host.exports["gh/prod/config.yml"] != "" || host.exports["gh/prod/hosts.yml"] != "" || host.store["gh-on-mac-off"] != "1" {
		t.Fatalf("off: exports %q store %q", host.exports, host.store)
	}
	on := true
	view = callUI(t, p, mustUI(t, protocol.UIParams{Kind: protocol.UIToggle, ID: "gh-on-mac", On: &on}))
	assertContains(t, view, `"value":true`)
	if !strings.Contains(host.exports["gh/prod/config.yml"], "http_unix_socket") || host.store["gh-on-mac-off"] != "" {
		t.Fatalf("on again: exports %q store %q", host.exports, host.store)
	}
	// The daemon hears the state at the start, at each look and at each change.
	if got := fmt.Sprint(host.switched); got != "[true true false true]" {
		t.Fatalf("the daemon was told %s", got)
	}
}

// The daemon is told that gh is off from the start when the vault's setting
// says so, or when the setting cannot be read.
func TestGhOffAtTheStart(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	for name, set := range map[string]func(*fakeHost){
		"switched off":       func(h *fakeHost) { h.store["gh-on-mac-off"] = "1" },
		"unreadable setting": func(h *fakeHost) { h.broken = true },
	} {
		host := newFakeHost()
		host.setSignedInOne()
		set(host)
		p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host.handle})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		start, _ := json.Marshal(protocol.StartParams{Vault: "prod", Channels: map[string]protocol.Channel{"api": {Address: "/tmp/cv/api.sock"}}})
		if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
			t.Fatal(err)
		}
		if got := fmt.Sprint(host.switched); got != "[false]" || host.exports["gh/prod/config.yml"] != "" {
			t.Errorf("%s: the daemon was told %s, config.yml %q", name, got, host.exports["gh/prod/config.yml"])
		}
	}
}
