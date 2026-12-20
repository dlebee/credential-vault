package digitalocean_test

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

const testToken = "wasm-secret-token-never-leak"

func TestPluginWasm(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)

	h := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"secret": {Address: "/tmp/digitalocean-secret.sock"},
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
	if h.daemonCalls("status") != 1 {
		t.Fatalf("start status calls %d", h.daemonCalls("status"))
	}

	view := callUI(t, p, protocol.UIParams{Kind: protocol.UIOpen})
	assertValid(t, view)
	assertSignedOut(t, view)
	assertNoToken(t, view, h)

	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-check"})
	assertValid(t, view)
	assertProgress(t, view, "Checking DigitalOcean")
	if h.daemonCalls("refresh") != 1 {
		t.Fatalf("check refresh calls %d", h.daemonCalls("refresh"))
	}
	view = callUI(t, p, notify("refreshDone", h.statusJSON()))
	assertValid(t, view)
	assertSignedOut(t, view)

	h.secretResult = "cancelled"
	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-in"})
	assertValid(t, view)
	assertSignedOut(t, view)
	if h.askSecret != 1 {
		t.Fatalf("askSecret %d", h.askSecret)
	}
	if h.lastSecret.Label != "API token" || !strings.Contains(h.lastSecret.Reason, "DigitalOcean") {
		t.Fatalf("askSecret params %+v", h.lastSecret)
	}
	if h.lastSecret.Daemon != "cli" || h.lastSecret.Channel != "secret" {
		t.Fatalf("askSecret target %+v", h.lastSecret)
	}

	h.secretResult = "delivered"
	h.signedIn = true
	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-in"})
	assertValid(t, view)
	assertProgress(t, view, "Signing in to DigitalOcean")
	assertNoToken(t, view, h)
	if h.askSecret != 2 {
		t.Fatalf("askSecret %d", h.askSecret)
	}
	view = callUI(t, p, notify("signInDone", h.statusJSON()))
	assertValid(t, view)
	assertSignedIn(t, view)
	assertNoToken(t, view, h)

	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-refresh"})
	assertValid(t, view)
	assertProgress(t, view, "Checking DigitalOcean")
	view = callUI(t, p, notify("refreshDone", h.statusJSON()))
	assertValid(t, view)
	assertSignedIn(t, view)

	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-out"})
	assertValid(t, view)
	assertProgress(t, view, "Signing out of DigitalOcean")
	if h.daemonCalls("signOut") != 1 {
		t.Fatalf("signOut calls %d", h.daemonCalls("signOut"))
	}
	view = callUI(t, p, notify("signOutDone", h.statusJSON()))
	assertValid(t, view)
	assertSignedOut(t, view)

	h.statusErr = "doctl is not available"
	view = callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-check"})
	assertValid(t, view)
	assertProgress(t, view, "Checking DigitalOcean")
	view = callUI(t, p, notify("refreshDone", h.statusJSON()))
	assertValid(t, view)
	if !strings.Contains(string(view), "doctl is not available") {
		t.Fatalf("error view %s", view)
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

func TestBadTokenSignInErrorView(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	start, err := json.Marshal(protocol.StartParams{Vault: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}

	h.secretResult = "delivered"
	h.signInError = "DigitalOcean rejected the token"
	view := callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-sign-in"})
	assertValid(t, view)
	assertProgress(t, view, "Signing in to DigitalOcean")
	view = callUI(t, p, notify("signInDone", h.statusJSON()))
	assertValid(t, view)
	assertSignedOut(t, view)
	if !strings.Contains(string(view), "DigitalOcean rejected the token") {
		t.Fatalf("missing sign-in error: %s", view)
	}
	if strings.Contains(string(view), testToken) {
		t.Fatal("token in view")
	}
	if strings.Contains(string(view), `"level":"error"`) && strings.Contains(string(view), testToken) {
		t.Fatal("token in error")
	}
}

func TestProgressViewFromWasm(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	start, err := json.Marshal(protocol.StartParams{Vault: "prod"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatal(err)
	}
	view := callUI(t, p, protocol.UIParams{Kind: protocol.UIClick, ID: "do-check"})
	assertValid(t, view)
	assertProgress(t, view, "Checking DigitalOcean")
}

type secretParams struct {
	Daemon  string `json:"daemon"`
	Channel string `json:"channel"`
	Reason  string `json:"reason"`
	Label   string `json:"label"`
}

type fakeHost struct {
	mu           sync.Mutex
	signedIn     bool
	statusErr    string
	signInError  string
	secretResult string
	askSecret    int
	lastSecret   secretParams
	calls        map[string]int
	audits       []string
	logs         []string
}

func newFakeHost() *fakeHost {
	return &fakeHost{secretResult: "delivered", calls: map[string]int{}}
}

func (h *fakeHost) daemonCalls(method string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.calls[method]
}

func (h *fakeHost) statusJSON() json.RawMessage {
	h.mu.Lock()
	defer h.mu.Unlock()
	st := map[string]any{
		"signedIn":     h.signedIn,
		"clusters":     []any{},
		"doctlVersion": "2.62.0",
		"doctlState":   "installed",
	}
	if h.statusErr != "" {
		st["signedIn"] = false
		st["error"] = h.statusErr
		st["doctlState"] = "missing"
		st["doctlVersion"] = ""
	} else if h.signInError != "" && !h.signedIn {
		st["signInError"] = h.signInError
	} else if h.signedIn {
		st["email"] = "lab@example.com"
		st["team"] = "Lab"
		st["clusters"] = []map[string]any{{
			"name": "doks-lab", "region": "nyc1", "version": "1.30.2", "added": true,
		}}
	}
	raw, _ := json.Marshal(st)
	return raw
}

func (h *fakeHost) handle(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
	if strings.Contains(string(req), testToken) {
		return nil, errUnexpected("token in host request")
	}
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
		h.mu.Lock()
		defer h.mu.Unlock()
		switch note.Method {
		case protocol.MethodAudit:
			params, err := note.DecodeAudit()
			if err != nil {
				return nil, err
			}
			h.audits = append(h.audits, params.Event+" "+fmtFields(params.Fields))
		case protocol.MethodLog:
			params, err := note.DecodeLog()
			if err != nil {
				return nil, err
			}
			h.logs = append(h.logs, params.Message)
		default:
			return nil, errUnexpected("notification " + note.Method)
		}
		return nil, nil
	case protocol.KindRequest:
		got, err := msg.Request()
		if err != nil {
			return nil, err
		}
		switch got.Method {
		case protocol.MethodDaemon:
			return h.daemon(got)
		case "askSecret":
			return h.secret(got)
		case "loginBox":
			// The throwaway login box is not installed here.
			resp, err := protocol.NewResult(got.ID, json.RawMessage(`{"available":false}`))
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		default:
			return nil, errUnexpected("request " + got.Method)
		}
	default:
		return nil, errUnexpected("message")
	}
}

func (h *fakeHost) daemon(got protocol.Request) (json.RawMessage, error) {
	params, err := got.DecodeDaemon()
	if err != nil {
		return nil, err
	}
	if params.Daemon != "cli" {
		return nil, errUnexpected("daemon " + params.Daemon)
	}
	h.mu.Lock()
	h.calls[params.Call.Method]++
	h.mu.Unlock()

	var result any
	switch params.Call.Method {
	case "status":
		return h.statusResult(got)
	case "refresh":
		result = map[string]any{"started": true}
	case "signOut":
		h.mu.Lock()
		h.signedIn = false
		h.signInError = ""
		h.mu.Unlock()
		result = map[string]any{"started": true}
	default:
		resp, err := protocol.NewErrorResponse(got.ID, protocol.Error{Code: protocol.CodeMethodNotFound, Message: "method not found"})
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	}
	raw, err := json.Marshal(result)
	if err != nil {
		return nil, err
	}
	resp, err := protocol.NewResult(got.ID, json.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	return json.Marshal(resp)
}

func (h *fakeHost) statusResult(got protocol.Request) (json.RawMessage, error) {
	raw := h.statusJSON()
	resp, err := protocol.NewResult(got.ID, raw)
	if err != nil {
		return nil, err
	}
	return json.Marshal(resp)
}

func (h *fakeHost) secret(got protocol.Request) (json.RawMessage, error) {
	var params secretParams
	if err := json.Unmarshal(got.Params, &params); err != nil {
		return nil, err
	}
	h.mu.Lock()
	h.askSecret++
	h.lastSecret = params
	result := h.secretResult
	h.mu.Unlock()
	raw, err := json.Marshal(map[string]string{"result": result})
	if err != nil {
		return nil, err
	}
	resp, err := protocol.NewResult(got.ID, json.RawMessage(raw))
	if err != nil {
		return nil, err
	}
	return json.Marshal(resp)
}

func notify(name string, params json.RawMessage) protocol.UIParams {
	return protocol.UIParams{Kind: protocol.UINotify, Name: name, Params: params}
}

func callUI(t *testing.T, p *wasmhost.Plugin, ev protocol.UIParams) json.RawMessage {
	t.Helper()
	params, err := json.Marshal(ev)
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, params)
	if err != nil {
		t.Fatalf("ui: %v", err)
	}
	return view
}

func assertValid(t *testing.T, view json.RawMessage) {
	t.Helper()
	if err := components.Validate(view); err != nil {
		t.Fatalf("tree: %v\n%s", err, view)
	}
}

func assertProgress(t *testing.T, view json.RawMessage, text string) {
	t.Helper()
	s := string(view)
	if !strings.Contains(s, text) {
		t.Fatalf("want progress %q: %s", text, view)
	}
	if !strings.Contains(s, `"progress"`) && !strings.Contains(s, `"progress":`) {
		if !strings.Contains(s, "progress") {
			t.Fatalf("missing progress: %s", view)
		}
	}
}

func assertSignedOut(t *testing.T, view json.RawMessage) {
	t.Helper()
	s := string(view)
	if !strings.Contains(s, "Not signed in to DigitalOcean") {
		t.Fatalf("want signed-out view: %s", view)
	}
	if !strings.Contains(s, "Sign in with a token") {
		t.Fatalf("missing sign-in button: %s", view)
	}
	if !strings.Contains(s, `"id":"do-sign-in"`) && !strings.Contains(s, `"id": "do-sign-in"`) {
		if !strings.Contains(s, "do-sign-in") {
			t.Fatalf("missing do-sign-in: %s", view)
		}
	}
}

func assertSignedIn(t *testing.T, view json.RawMessage) {
	t.Helper()
	s := string(view)
	if !strings.Contains(s, "Signed in as lab@example.com") {
		t.Fatalf("want signed-in view: %s", view)
	}
	for _, want := range []string{"doks-lab", "nyc1", "1.30.2", "added", "Refresh", "Sign out", "doctl", "2.62.0", "api.digitalocean.com"} {
		if !strings.Contains(s, want) {
			t.Fatalf("signed-in view missing %q: %s", want, view)
		}
	}
}

func assertNoToken(t *testing.T, view json.RawMessage, h *fakeHost) {
	t.Helper()
	if strings.Contains(string(view), testToken) {
		t.Fatal("token in view")
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range h.audits {
		if strings.Contains(a, testToken) {
			t.Fatal("token in audit")
		}
	}
	for _, l := range h.logs {
		if strings.Contains(l, testToken) {
			t.Fatal("token in log")
		}
	}
}

func fmtFields(fields map[string]string) string {
	b, _ := json.Marshal(fields)
	return string(b)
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

func errUnexpected(kind string) error {
	return unexpected("unexpected " + kind)
}
