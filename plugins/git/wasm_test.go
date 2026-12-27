package git_test

import (
	"bytes"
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

	"github.com/dlebee/credential-vault/core/gitconfig"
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

	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"git":    {Address: "127.0.0.1:41913"},
			"ssh":    {Address: "/tmp/cv-root/sockets/prod/git/ssh.sock"},
			"secret": {Address: "/tmp/git-secret.sock"},
		},
		Variables: map[string][]string{"hosts": {"github.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}
	if !h.called("proxy", "setHosts") || !h.called("proxy", "status") || !h.called("agent", "listKeys") {
		t.Fatalf("start calls %v", h.calls)
	}
	if h.exportName != "prod.gitconfig" {
		t.Fatalf("export %q", h.exportName)
	}
	if strings.Contains(h.exportBody, "gho_") {
		t.Fatal("export contained a host token")
	}
	if strings.Contains(h.exportBody, "sshCommand") {
		t.Fatal("export must not set core.sshCommand")
	}
	if strings.Contains(h.exportBody, "gpgsign") {
		t.Fatal("exported gitconfig must not contain gpgsign before Use to sign commits")
	}

	open := mustUI(t, protocol.UIParams{Kind: protocol.UIOpen})
	view, err := p.Call(context.Background(), protocol.MethodUI, open)
	if err != nil {
		t.Fatalf("ui open: %v", err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("open tree: %v\n%s", err, view)
	}
	if !strings.Contains(string(view), `"Hosts"`) || !strings.Contains(string(view), `"Signing keys"`) || strings.Contains(string(view), `"Setup"`) || !strings.Contains(string(view), `"id":"use-on-mac"`) {
		t.Fatalf("tabs missing: %s", view)
	}

	sel, err := json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, sel)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("select tree: %v\n%s", err, view)
	}

	token, _ := protocol.NewStringValue("auto")
	push, _ := protocol.NewStringValue("allowed")
	submit, err := json.Marshal(protocol.UIParams{Kind: protocol.UISubmit, ID: "edit-host", Values: map[string]protocol.UIValue{
		"host-token": token,
		"host-push":  push,
	}})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, submit)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("save tree: %v\n%s", err, view)
	}
	if !h.called("proxy", "saveHost") {
		t.Fatal("saveHost not called")
	}

	click := mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "add-host-btn"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("add form: %v\n%s", err, view)
	}

	custom, _ := protocol.NewStringValue("Git.Example.com")
	addPush, _ := protocol.NewStringValue("denied")
	add, err := json.Marshal(protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host", Values: map[string]protocol.UIValue{
		"custom-pattern": custom, "add-push": addPush,
	}})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, add)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("add host: %v\n%s", err, view)
	}
	if !h.called("proxy", "addHost") {
		t.Fatal("addHost not called")
	}
	// Git declares no hosts: the added host was asked first (Touch ID).
	h.mu.Lock()
	asked := h.asked
	h.mu.Unlock()
	if asked != "git.example.com:443" {
		t.Fatalf("asked %q before adding the host", asked)
	}

	sel, err = json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "edit:gitlab"})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, sel)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("select gitlab: %v\n%s", err, view)
	}
	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "remove-host"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("remove host: %v\n%s", err, view)
	}
	if !h.called("proxy", "removeHost") {
		t.Fatal("removeHost not called")
	}

	sel, err = json.Marshal(protocol.UIParams{Kind: protocol.UIClick, ID: "edit:github"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Call(context.Background(), protocol.MethodUI, sel); err != nil {
		t.Fatal(err)
	}

	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "paste-token"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("paste: %v\n%s", err, view)
	}
	if !h.called("proxy", "prepareSecret") || !h.askSecret {
		t.Fatal("paste path missed prepareSecret or askSecret")
	}
	if strings.Contains(string(view), "s3cret") {
		t.Fatal("secret leaked into view")
	}

	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "make-key-btn"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("make form: %v\n%s", err, view)
	}
	name, _ := protocol.NewStringValue("work")
	mk, err := json.Marshal(protocol.UIParams{Kind: protocol.UISubmit, ID: "make-key", Values: map[string]protocol.UIValue{"key-name": name}})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, mk)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("make key: %v\n%s", err, view)
	}
	if !h.called("agent", "makeKey") {
		t.Fatal("makeKey not called")
	}
	if !strings.Contains(string(view), `"progress"`) {
		t.Fatalf("make key busy view missing progress: %s", view)
	}

	note, err := json.Marshal(protocol.UIParams{
		Kind:   protocol.UINotify,
		Name:   "makeKeyDone",
		Params: json.RawMessage(`{"ok":true}`),
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, note)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("makeKeyDone: %v\n%s", err, view)
	}
	if strings.Contains(string(view), `"progress"`) {
		t.Fatalf("progress still showing after makeKeyDone: %s", view)
	}

	h.mu.Lock()
	keyID := h.keyID
	h.mu.Unlock()
	ksel, err := json.Marshal(protocol.UIParams{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{keyID}})
	if err != nil {
		t.Fatal(err)
	}
	view, err = p.Call(context.Background(), protocol.MethodUI, ksel)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("key select: %v\n%s", err, view)
	}
	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "use-key"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("use key: %v\n%s", err, view)
	}
	if !h.called("agent", "useKey") {
		t.Fatal("useKey not called")
	}
	h.mu.Lock()
	exportBody := h.exportBody
	h.mu.Unlock()
	if !strings.Contains(exportBody, "format = ssh") || !strings.Contains(exportBody, "signingkey = ") {
		t.Fatalf("signing export %s", exportBody)
	}
	if strings.Contains(exportBody, "gpgsign") {
		t.Fatal("without a helper the export must not contain gpgsign")
	}
	if strings.Contains(exportBody, `[gpg "ssh"]`) || strings.Contains(exportBody, "program =") {
		t.Fatal("without a helper the export must not set gpg.ssh.program")
	}
	assertGitConfig(t, exportBody, map[string]string{
		"gpg.format":      "ssh",
		"user.signingkey": "",
	}, []string{"gpg.ssh.program", "commit.gpgsign"})
	if strings.Contains(exportBody, "sshCommand") {
		t.Fatal("signing export set core.sshCommand")
	}
	if !strings.Contains(string(view), "SSH_AUTH_SOCK") {
		t.Fatalf("no-helper signing note missing: %s", view)
	}

	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "delete-key"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("delete key: %v\n%s", err, view)
	}
	if !h.called("agent", "deleteKey") {
		t.Fatal("deleteKey not called")
	}

	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "git-check"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("check: %v\n%s", err, view)
	}
	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "git-fix"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("fix: %v\n%s", err, view)
	}
	click = mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "setup-done"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("setup done: %v\n%s", err, view)
	}

	merge, err := json.Marshal(protocol.MergeParams{Files: map[string]string{"prod": "IyB4Cg=="}})
	if err != nil {
		t.Fatal(err)
	}
	// The app writes Git's shared include itself: plugin.wasm has no merge.
	if _, err := p.Call(context.Background(), protocol.MethodMerge, merge); err == nil {
		t.Fatal("plugin.wasm still exports merge")
	}

	if _, err := p.Call(context.Background(), protocol.MethodStop, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

// A source with many hosts may be asked in parts. When a later part is
// refused, Git gives back what earlier parts allowed and does not add
// the source.
func TestPluginWasmAddSourcePartlyApproved(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	h.sources = []map[string]any{{
		"plugin": "sample-git", "title": "Sample", "signedIn": true,
		"hosts": []string{"a.example.com", "b.example.com"},
		"ask":   []string{"a.example.com", "b.example.com"},
	}}
	h.askAdded = []string{"a.example.com:443"}
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"git":    {Address: "127.0.0.1:41913"},
			"ssh":    {Address: "/tmp/cv-root/sockets/prod/git/ssh.sock"},
			"secret": {Address: "/tmp/git-secret.sock"},
		},
		Variables: map[string][]string{"hosts": {"github.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodUI, mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "add-host-btn"})); err != nil {
		t.Fatal(err)
	}
	pick, _ := protocol.NewStringValue("sample-git")
	push, _ := protocol.NewStringValue("denied")
	view, err := p.Call(context.Background(), protocol.MethodUI, mustUI(t, protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host", Values: map[string]protocol.UIValue{
		"add-source": pick, "add-push": push,
	}}))
	if err != nil {
		t.Fatal(err)
	}
	if h.called("proxy", "addSource") {
		t.Fatal("source added though a part was refused")
	}
	h.mu.Lock()
	dropped := strings.Join(h.dropped, ",")
	h.mu.Unlock()
	if dropped != "a.example.com:443" {
		t.Fatalf("dropped %q, want the host the earlier part allowed", dropped)
	}
	if !strings.Contains(string(view), "was not added") {
		t.Fatalf("refusal not shown: %s", view)
	}
}

// A host whose stored token the proxy dropped says so in the Hosts table.
func TestPluginWasmSaysSetTheTokenAgain(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)
	h := newFakeHost()
	h.hosts = []map[string]any{{
		"id": "git-corp-com", "name": "Custom", "patterns": []string{"git.corp.com", "git-corp.com"},
		"token": "auto", "push": "denied", "hasPaste": false, "pasteAgain": true,
	}}
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })
	start, err := json.Marshal(protocol.StartParams{
		Vault: "prod",
		Channels: map[string]protocol.Channel{
			"git":    {Address: "127.0.0.1:41913"},
			"ssh":    {Address: "/tmp/cv-root/sockets/prod/git/ssh.sock"},
			"secret": {Address: "/tmp/git-secret.sock"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, mustUI(t, protocol.UIParams{Kind: protocol.UIOpen}))
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("open tree: %v\n%s", err, view)
	}
	if !strings.Contains(string(view), "set the token again · push denied") {
		t.Fatalf("the table does not say to set the token again: %s", view)
	}
}

func TestPluginWasmSigningHelper(t *testing.T) {
	requireWasip1(t)
	wasm := buildPluginWasm(t)

	h := newFakeHost()
	p, err := wasmhost.Load(context.Background(), wasm, wasmhost.Limits{Host: h.handle})
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	t.Cleanup(func() { _ = p.Close() })

	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
	if runtime.GOOS == "windows" {
		helper = "C:/Program Files/Credential Vault/cv.exe" // plugins get forward slashes, as the engine sends them
	}
	h.helper = filepath.FromSlash(helper)
	start, err := json.Marshal(protocol.StartParams{
		Vault:  "prod",
		Helper: helper,
		Channels: map[string]protocol.Channel{
			"git":    {Address: "127.0.0.1:41913"},
			"ssh":    {Address: "/tmp/cv-root/sockets/prod/git/ssh.sock"},
			"secret": {Address: "/tmp/git-secret.sock"},
		},
		Variables: map[string][]string{"hosts": {"github.com", "*.visualstudio.com"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.Call(context.Background(), protocol.MethodStart, start); err != nil {
		t.Fatalf("start: %v", err)
	}
	if strings.Contains(h.exportBody, "gpgsign") {
		t.Fatal("exported gitconfig must not contain gpgsign before Use to sign commits")
	}
	if strings.Contains(h.exportBody, "insteadOf = https://*.") {
		t.Fatal("wildcard insteadOf is not a git prefix")
	}
	if !strings.Contains(h.exportBody, "insteadOf = https://github.com/") {
		t.Fatalf("exact host insteadOf missing:\n%s", h.exportBody)
	}

	h.mu.Lock()
	h.keys = []map[string]any{{
		"id": "key-aabbccdd", "name": "work", "type": "ed25519",
		"public": "ssh-ed25519 AAAATEST work@prod", "fingerprint": "SHA256:abcd…xyz",
		"made": "19 Dec", "sign": false,
	}}
	h.keyID = "key-aabbccdd"
	h.mu.Unlock()

	ksel, err := json.Marshal(protocol.UIParams{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{"key-aabbccdd"}})
	if err != nil {
		t.Fatal(err)
	}
	view, err := p.Call(context.Background(), protocol.MethodUI, ksel)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("key select: %v\n%s", err, view)
	}
	click := mustUI(t, protocol.UIParams{Kind: protocol.UIClick, ID: "use-key"})
	view, err = p.Call(context.Background(), protocol.MethodUI, click)
	if err != nil {
		t.Fatal(err)
	}
	if err := components.Validate(view); err != nil {
		t.Fatalf("use key: %v\n%s", err, view)
	}
	h.mu.Lock()
	exportBody := h.exportBody
	h.mu.Unlock()
	if !strings.Contains(exportBody, "format = ssh") || !strings.Contains(exportBody, "signingkey = ") || !strings.Contains(exportBody, "gpgsign = true") {
		t.Fatalf("helper signing export %s", exportBody)
	}
	if strings.Contains(exportBody, "[credential-vault]") {
		t.Fatal("export must not write a vault name for the helper")
	}
	if strings.Contains(exportBody, "ssh-keygen --vault") {
		t.Fatal("git cannot exec gpg.ssh.program with extra words")
	}
	assertGitConfig(t, exportBody, map[string]string{
		"gpg.format":      "ssh",
		"gpg.ssh.program": helper,
		"commit.gpgsign":  "true",
	}, []string{"credential-vault.vault"})
	if !strings.Contains(string(view), helper+" ssh-keygen --vault prod") {
		t.Fatalf("helper CLI missing from keys tab: %s", view)
	}

	if _, err := p.Call(context.Background(), protocol.MethodStop, json.RawMessage(`{}`)); err != nil {
		t.Fatalf("stop: %v", err)
	}
}

type fakeHost struct {
	mu         sync.Mutex
	calls      []string
	asked      string
	hook       string
	hosts      []map[string]any
	keys       []map[string]any
	keyID      string
	store      map[string]string
	exportName string
	exportBody string
	helper     string
	askSecret  bool
	// sources is what proxy.sources returns; askAdded, when set, makes
	// askHosts refuse after allowing these hosts in an earlier part.
	sources  []map[string]any
	askAdded []string
	dropped  []string
}

func newFakeHost() *fakeHost {
	return &fakeHost{
		hosts: []map[string]any{{
			"id": "github", "name": "GitHub", "patterns": []string{"github.com"},
			"token": "gh", "push": "denied", "hasPaste": false,
		}},
		store: map[string]string{},
	}
}

func (h *fakeHost) called(daemon, method string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	want := daemon + "." + method
	for _, c := range h.calls {
		if c == want {
			return true
		}
	}
	return false
}

func (h *fakeHost) handle(_ context.Context, req json.RawMessage) (json.RawMessage, error) {
	msg, err := protocol.Decode(req)
	if err != nil {
		return nil, err
	}
	if msg.Kind() == protocol.KindNotification {
		return nil, nil
	}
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
		h.mu.Lock()
		h.calls = append(h.calls, params.Daemon+"."+params.Call.Method)
		h.mu.Unlock()
		result := h.daemonResult(params.Daemon, params.Call.Method, params.Call.Params)
		resp, err := protocol.NewResult(got.ID, result)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	case "askHosts":
		h.mu.Lock()
		added := h.askAdded
		h.mu.Unlock()
		perr, err := protocol.NewError(protocol.CodeInternalError, "only part allowed: declined", map[string]any{"added": added})
		if err != nil {
			return nil, err
		}
		resp, err := protocol.NewErrorResponse(got.ID, perr)
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	case "dropHosts":
		var dp struct {
			Hosts []string `json:"hosts"`
		}
		_ = json.Unmarshal(got.Params, &dp)
		h.mu.Lock()
		h.dropped = append(h.dropped, dp.Hosts...)
		h.mu.Unlock()
		resp, err := protocol.NewResult(got.ID, map[string]any{"dropped": []string{}})
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	case "macHookup":
		var p struct {
			Op string `json:"op"`
		}
		_ = json.Unmarshal(got.Params, &p)
		h.mu.Lock()
		if p.Op == "on" || p.Op == "off" {
			h.hook = p.Op
		}
		state := h.hook
		h.mu.Unlock()
		if state == "" {
			state = "off"
		}
		resp, err := protocol.NewResult(got.ID, map[string]string{"state": state, "file": "~/.gitconfig", "include": "~/.cv/exports/git/config"})
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	case protocol.MethodAskHost:
		params, err := got.DecodeAskHost()
		if err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.asked = params.Host
		h.mu.Unlock()
		resp, err := protocol.NewResult(got.ID, map[string]any{})
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	case protocol.MethodExport:
		// The Git plugin never writes git config text itself.
		return nil, fmt.Errorf("plugin.wasm sent a raw export")
	case protocol.MethodGitConfig:
		// Do what the app does: check the data, then render it with the
		// app's own renderer, using the app's vault, channel and helper.
		var params protocol.GitConfigParams
		dec := json.NewDecoder(bytes.NewReader(got.Params))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&params); err != nil {
			return nil, err
		}
		h.mu.Lock()
		f := gitconfig.File{Vault: "prod", GitAddr: "127.0.0.1:41913", Local: params.Local, Helper: h.helper,
			Signing: gitconfig.Signing{Public: params.Signing.Public, Sign: params.Signing.Sign}}
		h.mu.Unlock()
		for _, row := range params.Hosts {
			hr := gitconfig.Host{Patterns: row.Patterns}
			for _, u := range row.URLs {
				hr.URLs = append(hr.URLs, gitconfig.URL{Prefix: u.Prefix, Host: u.Host})
			}
			f.Hosts = append(f.Hosts, hr)
		}
		if err := gitconfig.Validate(f); err != nil {
			return nil, err
		}
		h.mu.Lock()
		h.exportName = "prod.gitconfig"
		h.exportBody = gitconfig.Render(f)
		h.mu.Unlock()
		resp, err := protocol.NewResult(got.ID, map[string]any{})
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
		}
	case "askSecret":
		h.mu.Lock()
		h.askSecret = true
		h.mu.Unlock()
		resp, err := protocol.NewResult(got.ID, map[string]string{"result": "delivered"})
		if err != nil {
			return nil, err
		}
		return json.Marshal(resp)
	}
	return nil, errUnexpected(got.Method)
}

func (h *fakeHost) daemonResult(daemon, method string, params json.RawMessage) any {
	h.mu.Lock()
	defer h.mu.Unlock()
	switch daemon + "." + method {
	case "proxy.setHosts", "proxy.status", "proxy.saveHost", "proxy.removeHost":
		if method == "setHosts" {
			var p struct {
				Hosts []string `json:"hosts"`
			}
			_ = json.Unmarshal(params, &p)
			seen := map[string]bool{}
			for _, host := range h.hosts {
				seen[fmt.Sprint(host["id"])] = true
			}
			for _, pattern := range p.Hosts {
				id, name := "github", "GitHub"
				if strings.HasPrefix(pattern, "*.") {
					id, name = "azure-devops", "Azure DevOps"
				}
				if seen[id] {
					continue
				}
				seen[id] = true
				h.hosts = append(h.hosts, map[string]any{
					"id": id, "name": name, "patterns": []string{pattern},
					"token": "paste", "push": "denied", "hasPaste": false,
				})
			}
		}
		if method == "saveHost" {
			var p struct {
				ID, Token, Push string
			}
			_ = json.Unmarshal(params, &p)
			for i, host := range h.hosts {
				if host["id"] == p.ID {
					if p.Token != "" {
						h.hosts[i]["token"] = p.Token
					}
					if p.Push != "" {
						h.hosts[i]["push"] = p.Push
					}
				}
			}
		}
		if method == "removeHost" {
			var p struct {
				ID string `json:"id"`
			}
			_ = json.Unmarshal(params, &p)
			out := h.hosts[:0]
			for _, host := range h.hosts {
				if host["id"] != p.ID {
					out = append(out, host)
				}
			}
			h.hosts = out
		}
		return map[string]any{"localToken": "local-test", "hosts": h.hosts, "gitVersion": "2.47.1"}
	case "proxy.sources":
		return map[string]any{"sources": h.sources}
	case "proxy.listHosts":
		return map[string]any{"hosts": h.hosts}
	case "proxy.addHost":
		h.hosts = append(h.hosts, map[string]any{"id": "gitlab", "name": "GitLab", "patterns": []string{"gitlab.com"}, "token": "paste", "push": "denied"})
		return map[string]any{"host": h.hosts[len(h.hosts)-1]}
	case "proxy.prepareSecret":
		return map[string]any{"ok": true}
	case "agent.listKeys":
		sign := map[string]any{}
		for _, k := range h.keys {
			if k["sign"] == true {
				sign = k
				break
			}
		}
		return map[string]any{"keys": h.keys, "signing": sign}
	case "agent.makeKey":
		h.keyID = "key-aabbccdd"
		k := map[string]any{"id": h.keyID, "name": "work", "type": "ed25519", "public": "ssh-ed25519 AAAATEST work@prod", "fingerprint": "SHA256:abcd…xyz", "made": "19 Dec", "sign": false}
		h.keys = append(h.keys, k)
		return map[string]any{"started": true}
	case "agent.useKey":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		for i := range h.keys {
			h.keys[i]["sign"] = h.keys[i]["id"] == p.ID
		}
		return map[string]any{"ok": true}
	case "agent.deleteKey":
		var p struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(params, &p)
		out := h.keys[:0]
		for _, k := range h.keys {
			if k["id"] != p.ID {
				out = append(out, k)
			}
		}
		h.keys = out
		return map[string]any{"ok": true}
	default:
		return map[string]any{}
	}
}

func mustUI(t *testing.T, p protocol.UIParams) json.RawMessage {
	t.Helper()
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func assertGitConfig(t *testing.T, body string, want map[string]string, absent []string) {
	t.Helper()
	gitBin := realGitForWasm(t)
	path := filepath.Join(t.TempDir(), "prod.gitconfig")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(gitBin, "config", "--file", path, "--list")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git config --file %s --list: %v\n%s\n%s", path, err, out, body)
	}
	listed := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("git config line %q", line)
		}
		listed[strings.ToLower(key)] = val
	}
	for key, wantVal := range want {
		got, ok := listed[strings.ToLower(key)]
		if !ok {
			t.Fatalf("missing %s in git config --list\n%s", key, body)
		}
		if wantVal != "" && got != wantVal {
			t.Fatalf("%s = %q, want %q\n%s", key, got, wantVal, body)
		}
	}
	for _, key := range absent {
		if _, ok := listed[strings.ToLower(key)]; ok {
			t.Fatalf("%s should be absent\n%s", key, body)
		}
	}
}

func realGitForWasm(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/opt/homebrew/bin/git", "/usr/bin/git", "/usr/local/bin/git"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Skip("real git is not installed")
	return ""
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
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	log, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build plugin.wasm: %v\n%s", err, log)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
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

func errUnexpected(method string) error { return unexpected("unexpected " + method) }
