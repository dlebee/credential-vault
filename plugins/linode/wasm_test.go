package linode_test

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
	signedIn := false
	var daemonCalls []string
	var askSecret int
	var audits []string
	var logs []string
	secretResult := "delivered"
	noLKE := false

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
				audits = append(audits, params.Event+" "+stringifyMap(params.Fields))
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
			switch got.Method {
			case protocol.MethodDaemon:
				params, err := got.DecodeDaemon()
				if err != nil {
					return nil, err
				}
				if params.Daemon != "cli" {
					return nil, errUnexpected("daemon", params.Daemon)
				}
				mu.Lock()
				daemonCalls = append(daemonCalls, params.Call.Method)
				in := signedIn
				lke := noLKE
				if params.Call.Method == "signOut" {
					signedIn = false
					in = false
				}
				mu.Unlock()
				result, err := json.Marshal(fakeStatus(in, lke))
				if err != nil {
					return nil, err
				}
				resp, err := protocol.NewResult(got.ID, json.RawMessage(result))
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			case "askSecret":
				var params struct {
					Daemon  string `json:"daemon"`
					Channel string `json:"channel"`
					Reason  string `json:"reason"`
					Label   string `json:"label"`
				}
				if err := json.Unmarshal(got.Params, &params); err != nil {
					return nil, err
				}
				if params.Daemon != "cli" || params.Channel != "secret" {
					return nil, errUnexpected("askSecret", params.Daemon+"/"+params.Channel)
				}
				mu.Lock()
				askSecret++
				if secretResult == "delivered" {
					signedIn = true
				}
				res := secretResult
				mu.Unlock()
				result, err := json.Marshal(map[string]string{"result": res})
				if err != nil {
					return nil, err
				}
				resp, err := protocol.NewResult(got.ID, json.RawMessage(result))
				if err != nil {
					return nil, err
				}
				return json.Marshal(resp)
			case "loginBox":
				// The throwaway login box is not installed here.
				resp, err := protocol.NewResult(got.ID, json.RawMessage(`{"available":false}`))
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

	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: host})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"secret": {Address: "/tmp/linode-secret.sock"},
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

	open, err := json.Marshal(protocol.UIParams{Kind: protocol.UIOpen})
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatalf("ui open: %v", err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("signed-out tree: %v\n%s", err, view)
	}
	assertSignedOut(t, view)
	if strings.Contains(string(view), "linode-lab") {
		t.Fatal("token in signed-out view")
	}

	click := func(id string) json.RawMessage {
		t.Helper()
		params, err := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		view, err := p.Call(context.Background(), protocol.MethodUI, params)
		if err != nil {
			t.Fatalf("ui click %s: %v", id, err)
		}
		if err := components.Validate(view); err != nil {
			t.Fatalf("click %s tree: %v\n%s", id, err, view)
		}
		return view
	}

	view = click("linode-check")
	assertSignedOut(t, view)

	mu.Lock()
	secretResult = "cancelled"
	mu.Unlock()
	view = click("linode-signin")
	assertSignedOut(t, view)

	mu.Lock()
	secretResult = "delivered"
	mu.Unlock()
	view = click("linode-signin")
	assertSignedIn(t, view)
	if strings.Contains(string(view), "linode-lab") {
		t.Fatal("token in signed-in view")
	}

	view = click("linode-refresh")
	assertSignedIn(t, view)

	// A token without Kubernetes access: still signed in, and the tab says
	// plainly why there are no clusters.
	mu.Lock()
	noLKE = true
	mu.Unlock()
	view = click("linode-refresh")
	if v := string(view); !strings.Contains(v, "Signed in as lab@example.com") ||
		!strings.Contains(v, "has no Kubernetes access") || strings.Contains(v, `"level":"warning"`) || strings.Contains(v, "linode-clusters") {
		t.Fatalf("no-Kubernetes-access view: %s", view)
	}
	mu.Lock()
	noLKE = false
	mu.Unlock()

	view = click("linode-signout")
	assertSignedOut(t, view)

	mu.Lock()
	if askSecret != 2 {
		t.Fatalf("askSecret calls %d, want 2", askSecret)
	}
	if !containsCall(daemonCalls, "status") || !containsCall(daemonCalls, "refresh") || !containsCall(daemonCalls, "signOut") {
		t.Fatalf("daemon calls %v", daemonCalls)
	}
	for _, line := range append(append([]string{}, audits...), logs...) {
		if strings.Contains(line, "linode-lab") {
			t.Fatalf("token in audit/log %q", line)
		}
	}
	mu.Unlock()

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

func fakeStatus(signedIn, noLKE bool) map[string]any {
	if !signedIn {
		return map[string]any{
			"signedIn":    false,
			"clusters":    []any{},
			"toolVersion": "5.71.0",
			"toolState":   "installed",
		}
	}
	if noLKE {
		return map[string]any{
			"signedIn":     true,
			"email":        "lab@example.com",
			"clusters":     []any{},
			"clustersNote": "This token has no Kubernetes access.",
			"toolVersion":  "5.71.0",
			"toolState":    "installed",
		}
	}
	return map[string]any{
		"signedIn": true,
		"email":    "lab@example.com",
		"clusters": []map[string]string{{
			"id": "101", "label": "lke-dev", "region": "us-east", "version": "1.29.4", "status": "ready",
		}},
		"toolVersion": "5.71.0",
		"toolState":   "installed",
	}
}

func assertSignedOut(t *testing.T, raw json.RawMessage) {
	t.Helper()
	s := string(raw)
	if !strings.Contains(s, "Not signed in to Linode in this vault") {
		t.Fatalf("signed-out status missing: %s", raw)
	}
	if !strings.Contains(s, "Sign in with a token") {
		t.Fatalf("sign-in button missing: %s", raw)
	}
	if !strings.Contains(s, "Check again") {
		t.Fatalf("check button missing: %s", raw)
	}
	if strings.Contains(s, `"id":"linode-signout"`) || strings.Contains(s, `"id": "linode-signout"`) {
		t.Fatalf("sign out on signed-out view: %s", raw)
	}
	if strings.Contains(s, "linode-cli") {
		t.Fatalf("tools table on signed-out view: %s", raw)
	}
}

func assertSignedIn(t *testing.T, raw json.RawMessage) {
	t.Helper()
	s := string(raw)
	if !strings.Contains(s, "Signed in as lab@example.com") {
		t.Fatalf("signed-in status missing: %s", raw)
	}
	if !strings.Contains(s, "lke-dev") {
		t.Fatalf("cluster missing: %s", raw)
	}
	if !strings.Contains(s, "Refresh") || !strings.Contains(s, "Sign out") {
		t.Fatalf("refresh/sign out missing: %s", raw)
	}
	if !strings.Contains(s, "linode-cli") {
		t.Fatalf("tools table missing: %s", raw)
	}
	if !strings.Contains(s, "api.linode.com") {
		t.Fatalf("host note missing: %s", raw)
	}
}

func containsCall(calls []string, method string) bool {
	for _, c := range calls {
		if c == method {
			return true
		}
	}
	return false
}

func stringifyMap(m map[string]string) string {
	b, _ := json.Marshal(m)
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

func errUnexpected(kind, value string) error {
	return unexpected("unexpected " + kind + " " + value)
}
