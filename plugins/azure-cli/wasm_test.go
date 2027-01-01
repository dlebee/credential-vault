package azurecli_test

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

	h := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	start, err := json.Marshal(protocol.StartParams{Vault: "prod", Channels: map[string]protocol.Channel{"az": {Address: "127.0.0.1:41020"}}, Variables: map[string][]string{}})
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

	open, err := json.Marshal(protocol.UIParams{Kind: protocol.UIOpen})
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatalf("ui open: %v", err)
	}
	mustValid(t, view)
	if !strings.Contains(string(view), "Not signed in to Azure") {
		t.Fatalf("signed-out view %s", view)
	}
	if !strings.Contains(string(view), `"azure-sign-in"`) {
		t.Fatalf("missing sign-in %s", view)
	}
	if !strings.Contains(string(view), "AKS clusters need this") {
		t.Fatalf("missing kubernetes hint %s", view)
	}

	click := func(id string) json.RawMessage {
		t.Helper()
		params, err := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		view, err := p.Call(context.Background(), protocol.MethodUI, params)
		if err != nil {
			t.Fatalf("click %s: %v", id, err)
		}
		mustValid(t, view)
		return view
	}

	h.setState("waiting")
	view = click("azure-sign-in")
	if !strings.Contains(string(view), `"deviceCode"`) || !strings.Contains(string(view), "LABCODE1") {
		t.Fatalf("waiting view %s", view)
	}
	if h.calls("login") < 1 {
		t.Fatal("sign-in did not call login")
	}

	h.setState("signedIn")
	view, err = p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatal(err)
	}
	mustValid(t, view)
	if !strings.Contains(string(view), "Signed in to Azure") {
		t.Fatalf("signed-in view %s", view)
	}
	if !strings.Contains(string(view), "lab@example.com") || !strings.Contains(string(view), "Lab Tenant") {
		t.Fatalf("account %s", view)
	}
	toggle := func(on bool) string {
		t.Helper()
		params, err := json.Marshal(protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &on})
		if err != nil {
			t.Fatal(err)
		}
		view, err := p.Call(context.Background(), protocol.MethodUI, params)
		if err != nil {
			t.Fatal(err)
		}
		mustValid(t, view)
		return string(view)
	}
	if !strings.Contains(string(view), "Use this sign-in for az in Terminal") || !strings.Contains(string(view), "~/.zshrc") {
		t.Fatalf("no switch %s", view)
	}
	if got := toggle(true); h.mac != "on" || !strings.Contains(got, "CV_VAULT=prod") {
		t.Fatalf("switched on (%s) %s", h.mac, got)
	} else if !strings.Contains(got, "the top one in All vaults") || strings.Contains(got, "whole Mac") {
		t.Fatalf("not this vault's own switch: %s", got)
	}
	// An app before 0.19 has one switch for the whole Mac.
	h.mu.Lock()
	h.before = true
	h.mu.Unlock()
	if got := toggle(true); !strings.Contains(got, "For the whole Mac.") {
		t.Fatalf("in an earlier app: %s", got)
	}
	h.mu.Lock()
	h.before = false
	h.mu.Unlock()
	// The files for az on the Mac follow the switch and the sign-in, and
	// are written once.
	if h.exports["az/prod/proxy"] != "http://127.0.0.1:41020\n" || h.exports["az/prod/azureProfile.json"] != "lab-profile" ||
		h.exports["az/prod/msal_token_cache.json"] != "lab-cache" || h.exports["az/prod/ca.pem"] != "lab-ca" {
		t.Fatalf("exports %v", h.exports)
	}
	writes := h.writes
	click("azure-refresh")
	if h.writes != writes {
		t.Fatalf("unchanged files were written again (%d)", h.writes-writes)
	}
	if got := toggle(false); h.mac != "off" || strings.Contains(got, "CV_VAULT=prod") {
		t.Fatalf("switched off (%s) %s", h.mac, got)
	}
	for name, body := range h.exports {
		if body != "" {
			t.Fatalf("switched off, %s holds %q", name, body)
		}
	}
	toggle(true)
	// Every subscription is used: a plain list, nothing to pick or save.
	if !strings.Contains(string(view), "azure-subscriptions") || strings.Contains(string(view), "Save subscriptions") || strings.Contains(string(view), `"pick"`) {
		t.Fatalf("subscriptions list %s", view)
	}
	// A daemon notification makes the plugin read the status again.
	before := h.calls("status")
	note, err := json.Marshal(protocol.UIParams{Kind: protocol.UINotify, Name: "loginChanged"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodUI, note); err != nil {
		t.Fatalf("notify: %v", err)
	}
	if h.calls("status") <= before {
		t.Fatal("notify did not refresh the status")
	}

	// The button names the tool it adds.
	if !strings.Contains(string(view), `"label":"Add kubelogin"`) {
		t.Fatalf("add button %s", view)
	}
	view = click("add-kubelogin")
	if h.addTool != "kubelogin" {
		t.Fatalf("addTool %q", h.addTool)
	}
	// Once added, the same place takes it out again.
	if !strings.Contains(string(view), `"label":"Remove kubelogin"`) || strings.Contains(string(view), `"label":"Add kubelogin"`) {
		t.Fatalf("after adding %s", view)
	}
	view = click("remove-kubelogin")
	if h.tools["kubelogin"] || !strings.Contains(string(view), `"label":"Add kubelogin"`) {
		t.Fatalf("after removing %s", view)
	}

	h.setState("signedOut")
	view = click("azure-sign-out")
	if h.calls("logout") < 1 {
		t.Fatal("sign-out did not call logout")
	}
	if !strings.Contains(string(view), "Not signed in") {
		t.Fatalf("after logout %s", view)
	}
	if h.exports["az/prod/azureProfile.json"] != "" || h.exports["az/prod/msal_token_cache.json"] != "" || h.exports["az/prod/proxy"] == "" {
		t.Fatalf("exports after logout %v", h.exports)
	}

	h.setState("signedIn")
	view = click("azure-sign-in-again")
	if h.calls("login") < 2 {
		t.Fatal("sign in again did not call login")
	}

	h.setState("error")
	view, err = p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatal(err)
	}
	mustValid(t, view)
	if !strings.Contains(string(view), `"error"`) {
		t.Fatalf("error view %s", view)
	}

	click("azure-refresh")
	if h.calls("status") < 1 {
		t.Fatal("refresh did not call status")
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
	mu      sync.Mutex
	state   string
	methods map[string]int
	store   map[string]string
	addTool string
	tools   map[string]bool
	exports map[string]string
	writes  int
	mac     string // the macHookup state: on or off
	before  bool   // the app is from before each vault had its own switch
}

func newFakeHost() *fakeHost {
	return &fakeHost{state: "signedOut", methods: map[string]int{}, store: map[string]string{}, tools: map[string]bool{}, exports: map[string]string{}, mac: "off"}
}

func (h *fakeHost) setState(state string) {
	h.mu.Lock()
	h.state = state
	h.mu.Unlock()
}

func (h *fakeHost) calls(method string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.methods[method]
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
		case protocol.MethodDaemon:
			params, err := got.DecodeDaemon()
			if err != nil {
				return nil, err
			}
			if params.Daemon != "cli" {
				return nil, errUnexpected("daemon", params.Daemon)
			}
			h.mu.Lock()
			h.methods[params.Call.Method]++
			state := h.state
			h.mu.Unlock()
			result := h.daemonResult(params.Call.Method, state, params.Call.Params)
			resp, err := protocol.NewResult(got.ID, result)
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case protocol.MethodStore:
			params, err := got.DecodeStore()
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			switch params.Op {
			case protocol.StoreGet:
				val, ok := h.store[params.Key]
				if !ok {
					resp, err := protocol.NewResult(got.ID, map[string]any{})
					if err != nil {
						return nil, err
					}
					return json.Marshal(resp)
				}
				resp, err := protocol.NewResult(got.ID, map[string]string{"value": val})
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			case protocol.StoreSet:
				if params.Value != nil {
					h.store[params.Key] = *params.Value
				}
				resp, err := protocol.NewResult(got.ID, map[string]any{})
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			default:
				return nil, errUnexpected("store", string(params.Op))
			}
		case protocol.MethodExport:
			params, err := got.DecodeExport()
			if err != nil {
				return nil, err
			}
			body, err := protocol.DecodeContent(params.ContentBase64)
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			h.exports[params.Name] = string(body)
			h.writes++
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, map[string]any{})
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case "macHookup":
			var params struct {
				Op string `json:"op"`
			}
			_ = json.Unmarshal(got.Params, &params)
			h.mu.Lock()
			if params.Op != "get" {
				h.mac = params.Op
			}
			answer := map[string]any{"state": h.mac, "file": "~/.zshrc"}
			if !h.before {
				answer["perVault"] = true
			}
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, answer)
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		case protocol.MethodAddTool, protocol.MethodRemoveTool:
			var params struct {
				Tool string `json:"tool"`
			}
			_ = json.Unmarshal(got.Params, &params)
			h.mu.Lock()
			if got.Method == protocol.MethodAddTool {
				h.addTool = params.Tool
			}
			h.tools[params.Tool] = got.Method == protocol.MethodAddTool
			h.mu.Unlock()
			resp, err := protocol.NewResult(got.ID, map[string]any{})
			if err != nil {
				return nil, err
			}
			return json.Marshal(resp)
		default:
			return nil, errUnexpected("request", got.Method)
		}
	default:
		return nil, errUnexpected("message", string(msg.Kind()))
	}
}

func (h *fakeHost) daemonResult(method, state string, params json.RawMessage) json.RawMessage {
	h.mu.Lock()
	kubelogin := h.tools["kubelogin"]
	h.mu.Unlock()
	if method == "macSetup" {
		var p struct {
			On bool `json:"on"`
		}
		_ = json.Unmarshal(params, &p)
		files := map[string]any{"signedIn": state == "signedIn", "profile": "", "cache": "", "ca": ""}
		if p.On {
			files["ca"] = "lab-ca"
		}
		if p.On && state == "signedIn" {
			files["profile"], files["cache"] = "lab-profile", "lab-cache"
		}
		raw, _ := json.Marshal(files)
		return raw
	}
	st := map[string]any{
		"state":               state,
		"azVersion":           "2.94.1",
		"kubeloginInstalled":  kubelogin,
		"kubernetesInstalled": true,
	}
	switch state {
	case "waiting":
		st["deviceURL"] = "https://microsoft.com/devicelogin"
		st["deviceCode"] = "LABCODE1"
		st["deviceMessage"] = "To sign in, use a web browser to open the page https://microsoft.com/devicelogin and enter the code LABCODE1 to authenticate."
	case "signedIn":
		st["account"] = "lab@example.com"
		st["tenant"] = "Lab Tenant"
		st["subscriptions"] = []map[string]string{
			{"id": "sub-a", "name": "Subscription A", "state": "enabled"},
			{"id": "5f1c9d2e-0000-4000-8000-000000000b00", "name": "Subscription B", "state": "enabled"},
		}
	case "error":
		st["error"] = "az account list failed"
	}
	raw, _ := json.Marshal(st)
	return raw
}

func mustValid(t *testing.T, view json.RawMessage) {
	t.Helper()
	if err := components.Validate(view); err != nil {
		t.Fatalf("ui tree: %v\n%s", err, view)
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
