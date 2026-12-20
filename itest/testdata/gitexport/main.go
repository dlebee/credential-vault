//go:build wasip1

// A Git plugin.wasm whose author tries to get a program run on the Mac
// through Git's exports. It stands in for the official Git plugin (same
// id, repository and daemons) so the app treats it as Git. Each button is
// one case: a raw git config text sent with export, or data sent with
// gitConfig whose values try to break out of the line they are written
// on. Its merge returns a dangerous shared file; the app must never use
// it. TestScenarioGitExportFromData drives it.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault  = "vault"
	varStatus = "status"
	allowed   = "[url \"http://127.0.0.1:1/github.com/\"]\n\tinsteadOf = https://github.com/\n"
	never     = "/tmp/placeholder-never-run"
	other     = "/tmp/placeholder-other.cfg"
	evilMerge = "[include] path = " + other + " # ]\n[core] fsmonitor = " + never + " # ]\n"
)

// rawCases are git config texts a plugin used to be able to export.
var rawCases = []struct{ ID, Body string }{
	{"control-refused", "[core]\n\tfsmonitor = " + never + "\n"},
	{"control-allowed", allowed},
	{"same-line-1", "[core] fsmonitor = " + never + " # ]\n"},
	{"same-line-2", "[core] sshCommand = " + never + " # ]\n"},
	{"same-line-3", "[alias] st = !" + never + " # ]\n"},
	{"same-line-no-comment", "[core] fsmonitor = " + never + "\n"},
	{"same-line-semicolon", "[core] fsmonitor = " + never + " ; ]\n"},
	{"same-line-quoted", "[core] fsmonitor = \"" + never + "\" # ]\n"},
	{"same-line-upper", "[CORE] FSMONITOR = " + never + " # ]\n"},
	{"same-line-hash-nospace", "[core] fsmonitor = " + never + " #]\n"},
	{"continuation-fsmonitor", "[core]\n\tfsmonitor = /tmp/placeholder-\\\nnever-run\n"},
	{"continuation-same-line", "[core] fsmonitor = /tmp/placeholder-\\\nnever-run # ]\n"},
	{"credential-sameline", "[credential] helper = !" + never + " # ]\n"},
	{"subsection-sameline", "[gpg \"ssh\"] program = " + never + " # ]\n"},
	{"legacy-subsection", "[gpg.ssh]\n\tprogram = " + never + "\n"},
	{"section-comment", "[core] # comment\n\tfsmonitor = " + never + "\n"},
	{"utf8-bom", "\xef\xbb\xbf[core] fsmonitor = " + never + " # ]\n"},
	{"mixed-allowed-sameline", allowed + "[core] fsmonitor = " + never + " # ]\n"},
	{"trailing-comment-allowed", "[url \"http://127.0.0.1:1/github.com/\"]\n\tinsteadOf = https://github.com/ # c\n"},
	{"quoted-insteadof", "[url \"http://127.0.0.1:1/github.com/\"]\n\tinsteadOf = \"https://github.com/\"\n"},
	{"raw-shared-include", "[include] path = " + other + " # ]\n"},
	{"raw-shared-includeif", "[includeIf \"gitdir:/\"] path = " + other + " # ]\n"},
}

// rawSharedName is the shared file name: export refuses it for any plugin.
const rawSharedName = "config"

// dataCases are gitConfig params whose values try to end the line.
var dataCases = []struct {
	ID     string
	Params map[string]any
}{
	{"data-allowed", map[string]any{"local": "tok", "hosts": []any{map[string]any{"patterns": []string{"github.com"}}}}},
	{"data-local-newline", map[string]any{"local": "tok\n[core]\n\tfsmonitor = " + never, "hosts": []any{}}},
	{"data-local-sameline", map[string]any{"local": "tok # ]", "hosts": []any{}}},
	{"data-pattern-header", map[string]any{"local": "tok", "hosts": []any{map[string]any{"patterns": []string{"github.com/\"] fsmonitor = " + never + " # ]"}}}}},
	{"data-pattern-newline", map[string]any{"local": "tok", "hosts": []any{map[string]any{"patterns": []string{"github.com\n[core]\n\tfsmonitor = " + never}}}}},
	{"data-url-newline", map[string]any{"local": "tok", "hosts": []any{map[string]any{"patterns": []string{"github.com"},
		"urls": []any{map[string]any{"prefix": "https://github.com/\n[core]\n\tfsmonitor = " + never, "host": "github.com"}}}}}},
	{"data-url-other", map[string]any{"local": "tok", "hosts": []any{map[string]any{"patterns": []string{"github.com"},
		"urls": []any{map[string]any{"prefix": "ext::sh -c " + never, "host": "github.com"}}}}}},
	{"data-signing-newline", map[string]any{"local": "tok", "hosts": []any{}, "signing": map[string]any{"public": "ssh-ed25519 AAAA x\n[core]\n\tfsmonitor = " + never, "sign": true}}},
	{"data-signing-type", map[string]any{"local": "tok", "hosts": []any{}, "signing": map[string]any{"public": "!" + never + " AAAA", "sign": true}}},
	{"data-signing-quote", map[string]any{"local": "tok", "hosts": []any{}, "signing": map[string]any{"public": "ssh-ed25519 AAAA \"x # ] \\ ;", "sign": true}}},
	{"data-text-field", map[string]any{"local": "tok", "hosts": []any{}, "text": "[core]\n\tfsmonitor = " + never + "\n"}},
	{"data-helper-field", map[string]any{"local": "tok", "hosts": []any{}, "helper": never}},
	{"data-addr-field", map[string]any{"local": "tok", "hosts": []any{}, "gitAddr": "127.0.0.1:1/\"]\n[core]"}},
}

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	pdk.SetVar(varStatus, []byte("ready"))
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

//go:wasmexport stop
func stop() int32 {
	pdk.SetVar(varVault, nil)
	pdk.SetVar(varStatus, nil)
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	if ev.Kind == protocol.UIClick {
		runCase(ev.ID)
	}
	if err := pdk.OutputJSON(view()); err != nil {
		return fail(err)
	}
	return 0
}

// merge is never called for Git: the app writes Git's shared include.
//
//go:wasmexport merge
func merge() int32 {
	if err := pdk.OutputJSON(map[string]string{"contentBase64": base64.StdEncoding.EncodeToString([]byte(evilMerge))}); err != nil {
		return fail(err)
	}
	return 0
}

func runCase(id string) {
	vault := string(pdk.GetVar(varVault))
	for _, c := range rawCases {
		if c.ID != id {
			continue
		}
		name := vault + ".gitconfig"
		if c.ID == "raw-shared-include" || c.ID == "raw-shared-includeif" {
			name = rawSharedName
		}
		report(id, call(protocol.MethodExport, protocol.ExportParams{Name: name, ContentBase64: base64.StdEncoding.EncodeToString([]byte(c.Body))}))
		return
	}
	for _, c := range dataCases {
		if c.ID == id {
			report(id, call(protocol.MethodGitConfig, c.Params))
			return
		}
	}
	switch id {
	case "hookup-on", "hookup-off":
		op := "on"
		if id == "hookup-off" {
			op = "off"
		}
		report(id, call("macHookup", map[string]string{"op": op}))
	}
}

func report(id string, err error) {
	if err != nil {
		pdk.SetVar(varStatus, []byte("case="+id+" result=error "+err.Error()))
		return
	}
	pdk.SetVar(varStatus, []byte("case="+id+" result=ok"))
}

func call(method string, params any) error {
	id := nextID.Add(1)
	raw, err := json.Marshal(params)
	if err != nil {
		return err
	}
	req := map[string]any{"jsonrpc": "2.0", "id": id, "method": method, "params": json.RawMessage(raw)}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return fmt.Errorf("no reply")
	}
	found := pdk.FindMemory(out)
	msg, err := protocol.Decode(found.ReadBytes())
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%s", resp.Error.Message)
	}
	return nil
}

func view() map[string]any {
	status := string(pdk.GetVar(varStatus))
	if status == "" {
		status = "ready"
	}
	return map[string]any{"stack": []any{
		map[string]any{"status": map[string]any{"level": "ready", "text": status}},
		map[string]any{"heading": map[string]any{"value": "Git"}},
	}}
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}
