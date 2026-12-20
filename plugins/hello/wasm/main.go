//go:build wasip1

// Command wasm is Hello's plugin.wasm. It runs sandboxed in the app with
// the Extism ABI: exports start, stop, ui, and merge, and calls the app
// through the host function cv.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varCurl      = "curl"
	varVault     = "vault"
	varStatus    = "status"
	varLevel     = "level"
	buttonID     = "check"
	fetchID      = "fetch"
	fetchOtherID = "fetch-other"
	secretID     = "ask-secret"
	secretBoxID  = "ask-secret-box"
	exportID     = "export"
	varFetch     = "fetch"
	varSecret    = "secret"
	varExport    = "export"
	// askHostsID is a submit with values "hosts" (comma-separated) and
	// "reason". It calls askHosts, which only a plugin whose manifest
	// sets networkRules.dynamic may use; tests flip that in a copy.
	askHostsID = "ask-hosts"
	varAsk     = "ask"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

// start remembers the channel from params and pings hellod.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	api, ok := params.Channels["api"]
	if !ok {
		return fail(fmt.Errorf("start: channel api is missing"))
	}
	pdk.SetVar(varCurl, []byte(curlLine(api)))
	pdk.SetVar(varVault, []byte(params.Vault))
	if err := ping(); err != nil {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte(err.Error()))
	}
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// stop clears remembered state.
//
//go:wasmexport stop
func stop() int32 {
	pdk.SetVar(varCurl, nil)
	pdk.SetVar(varVault, nil)
	pdk.SetVar(varStatus, nil)
	pdk.SetVar(varLevel, nil)
	pdk.SetVar(varFetch, nil)
	pdk.SetVar(varSecret, nil)
	pdk.SetVar(varExport, nil)
	pdk.SetVar(varAsk, nil)
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the Hello tab. A click on Check again re-pings the daemon.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	if ev.Kind == protocol.UIClick && ev.ID == buttonID {
		if err := startCheck(); err != nil {
			pdk.SetVar(varLevel, []byte("warning"))
			pdk.SetVar(varStatus, []byte(err.Error()))
		} else {
			pdk.SetVar(varLevel, []byte("warning"))
			pdk.SetVar(varStatus, []byte("checking hellod"))
		}
	}
	if ev.Kind == protocol.UINotify && ev.Name == "checkDone" {
		applyCheck(ev.Params)
	}
	if ev.Kind == protocol.UIClick && ev.ID == fetchID {
		if err := fetch("api.github.com"); err != nil && string(pdk.GetVar(varFetch)) != "refused" {
			pdk.SetVar(varFetch, []byte(err.Error()))
		}
	}
	if ev.Kind == protocol.UIClick && ev.ID == fetchOtherID {
		if err := fetch("example.com"); err != nil && string(pdk.GetVar(varFetch)) != "refused" {
			pdk.SetVar(varFetch, []byte(err.Error()))
		}
	}
	if ev.Kind == protocol.UIClick && (ev.ID == secretID || ev.ID == secretBoxID) {
		if err := askSecret(ev.ID == secretBoxID); err != nil {
			pdk.SetVar(varSecret, []byte(err.Error()))
		}
	}
	if ev.Kind == protocol.UIClick && ev.ID == exportID {
		if err := writeExport(); err != nil {
			pdk.SetVar(varExport, []byte(err.Error()))
		}
	}
	if ev.Kind == protocol.UISubmit && ev.ID == askHostsID {
		hosts, _ := ev.Values["hosts"].Text()
		reason, _ := ev.Values["reason"].Text()
		pdk.SetVar(varAsk, []byte(askHosts(strings.Split(hosts, ","), reason)))
	}
	tree := view()
	if err := pdk.OutputJSON(tree); err != nil {
		return fail(err)
	}
	return 0
}

// merge rebuilds hello/all.txt from every vault's per-vault file.
//
//go:wasmexport merge
func merge() int32 {
	var params protocol.MergeParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("merge params: %w", err))
	}
	names := make([]string, 0, len(params.Files))
	for vault := range params.Files {
		names = append(names, vault)
	}
	sort.Strings(names)
	var body []byte
	for _, vault := range names {
		raw, err := base64.StdEncoding.DecodeString(params.Files[vault])
		if err != nil {
			return fail(fmt.Errorf("merge file %s: %w", vault, err))
		}
		body = append(body, raw...)
	}
	if err := pdk.OutputJSON(map[string]string{
		"contentBase64": base64.StdEncoding.EncodeToString(body),
	}); err != nil {
		return fail(err)
	}
	return 0
}

func startCheck() error {
	id := nextID.Add(1)
	call, err := protocol.NewRequest(protocol.NumberID(id), "check", nil)
	if err != nil {
		return fmt.Errorf("check request: %w", err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "hellod",
		Call:   call,
	})
	if err != nil {
		return fmt.Errorf("daemon request: %w", err)
	}
	reply, err := callHost(req)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	resp, err := msg.Response()
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("daemon: %s", resp.Error.Message)
	}
	return nil
}

func applyCheck(raw json.RawMessage) {
	var result struct {
		Pong  bool   `json:"pong"`
		Vault string `json:"vault"`
		Time  string `json:"time"`
		Text  string `json:"text"`
	}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &result)
	}
	if result.Text != "" && !result.Pong {
		pdk.SetVar(varLevel, []byte("ready"))
		pdk.SetVar(varStatus, []byte(result.Text))
		return
	}
	if !result.Pong {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte("hellod did not pong"))
		return
	}
	text := "pong"
	if result.Vault != "" {
		text = fmt.Sprintf("pong from %s", result.Vault)
	}
	if result.Time != "" {
		text += " at " + result.Time
	}
	pdk.SetVar(varLevel, []byte("ready"))
	pdk.SetVar(varStatus, []byte(text))
}

func writeExport() error {
	vault := string(pdk.GetVar(varVault))
	if vault == "" {
		return fmt.Errorf("vault is unknown")
	}
	body := []byte("hello from " + vault + "\n")
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodExport, protocol.ExportParams{
		Name:          "hello/" + vault + ".txt",
		ContentBase64: base64.StdEncoding.EncodeToString(body),
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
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
	pdk.SetVar(varExport, []byte("exported"))
	return nil
}

func ping() error {
	id := nextID.Add(1)
	call, err := protocol.NewRequest(protocol.NumberID(id), "ping", nil)
	if err != nil {
		return fmt.Errorf("ping request: %w", err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "hellod",
		Call:   call,
	})
	if err != nil {
		return fmt.Errorf("daemon request: %w", err)
	}
	reply, err := callHost(req)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	resp, err := msg.Response()
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	if resp.Error != nil {
		return fmt.Errorf("daemon: %s", resp.Error.Message)
	}
	var result struct {
		Pong  bool   `json:"pong"`
		Vault string `json:"vault"`
		Time  string `json:"time"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return fmt.Errorf("daemon result: %w", err)
	}
	if !result.Pong {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte("hellod did not pong"))
	} else {
		text := "pong"
		if result.Vault != "" {
			text = fmt.Sprintf("pong from %s", result.Vault)
		}
		if result.Time != "" {
			text += " at " + result.Time
		}
		pdk.SetVar(varLevel, []byte("ready"))
		pdk.SetVar(varStatus, []byte(text))
	}
	if err := notifyAudit(); err != nil {
		return err
	}
	if err := notifyLog(); err != nil {
		return err
	}
	return nil
}

func notifyAudit() error {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{
		Event:  "pinged",
		Fields: map[string]string{"daemon": "hellod"},
	})
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	_, err = callHost(note)
	if err != nil {
		return fmt.Errorf("audit: %w", err)
	}
	return nil
}

func notifyLog() error {
	note, err := protocol.NewNotification(protocol.MethodLog, protocol.LogParams{
		Level:   protocol.LevelInfo,
		Message: "pinged hellod",
	})
	if err != nil {
		return fmt.Errorf("log: %w", err)
	}
	_, err = callHost(note)
	if err != nil {
		return fmt.Errorf("log: %w", err)
	}
	return nil
}

func callHost(msg any) (json.RawMessage, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return nil, nil
	}
	found := pdk.FindMemory(out)
	return json.RawMessage(found.ReadBytes()), nil
}

func fetch(host string) error {
	id := nextID.Add(1)
	params, err := json.Marshal(map[string]string{"host": host})
	if err != nil {
		return err
	}
	call, err := protocol.NewRequest(protocol.NumberID(id), "fetch", json.RawMessage(params))
	if err != nil {
		return fmt.Errorf("fetch request: %w", err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "hellod",
		Call:   call,
	})
	if err != nil {
		return fmt.Errorf("daemon request: %w", err)
	}
	reply, err := callHost(req)
	if err != nil {
		return fmt.Errorf("daemon: %w", err)
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	resp, err := msg.Response()
	if err != nil {
		return fmt.Errorf("daemon reply: %w", err)
	}
	if resp.Error != nil {
		pdk.SetVar(varFetch, []byte("refused"))
		return fmt.Errorf("daemon: %s", resp.Error.Message)
	}
	pdk.SetVar(varFetch, []byte("allowed"))
	return nil
}

func askSecret(box bool) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "askSecret", map[string]any{
		"daemon":  "hellod",
		"channel": "secret",
		"reason":  "Hello needs a token",
		"label":   "token",
		"url":     "https://example.com/hello/tokens",
		"box":     box,
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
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
	var result struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return err
	}
	pdk.SetVar(varSecret, []byte(result.Result))
	switch result.Result {
	case "delivered", "cancelled", "opened", "unavailable":
		return nil
	}
	return fmt.Errorf("askSecret result %q", result.Result)
	return nil
}

// askHosts asks the vault to allow hosts and returns a line for the tab:
// "added: …", or "error: …" with the hosts allowed before a refusal.
func askHosts(hosts []string, reason string) string {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "askHosts", map[string]any{"hosts": hosts, "reason": reason})
	if err != nil {
		return "error: " + err.Error()
	}
	reply, err := callHost(req)
	if err != nil {
		return "error: " + err.Error()
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return "error: " + err.Error()
	}
	resp, err := msg.Response()
	if err != nil {
		return "error: " + err.Error()
	}
	var out struct {
		Added []string `json:"added"`
	}
	if resp.Error != nil {
		_ = json.Unmarshal(resp.Error.Data, &out)
		return fmt.Sprintf("error: %s; added: %s", resp.Error.Message, strings.Join(out.Added, ", "))
	}
	_ = json.Unmarshal(resp.Result, &out)
	return "added: " + strings.Join(out.Added, ", ")
}

func curlLine(ch protocol.Channel) string {
	return fmt.Sprintf("curl --cacert %s --cert %s --key %s %s/", ch.CA, ch.Cert, ch.Key, ch.Address)
}

func view() map[string]any {
	level := string(pdk.GetVar(varLevel))
	if level == "" {
		level = "warning"
	}
	status := string(pdk.GetVar(varStatus))
	if status == "" {
		status = "hellod has not been pinged"
	}
	curl := string(pdk.GetVar(varCurl))
	fetchText := string(pdk.GetVar(varFetch))
	if fetchText == "" {
		fetchText = "no fetch yet"
	}
	secretText := string(pdk.GetVar(varSecret))
	if secretText == "" {
		secretText = "no secret yet"
	}
	exportText := string(pdk.GetVar(varExport))
	if exportText == "" {
		exportText = "no export yet"
	}
	stack := []any{
		map[string]any{"status": map[string]any{"level": level, "text": status}},
		map[string]any{"heading": map[string]any{"value": "Hello"}},
		map[string]any{"copyLine": map[string]any{"value": curl}},
		map[string]any{"button": map[string]any{"id": buttonID, "label": "Check again"}},
		map[string]any{"status": map[string]any{"level": "ready", "text": fetchText}},
		map[string]any{"button": map[string]any{"id": fetchID, "label": "Fetch GitHub"}},
		map[string]any{"button": map[string]any{"id": fetchOtherID, "label": "Fetch other"}},
		map[string]any{"status": map[string]any{"level": "ready", "text": secretText}},
		map[string]any{"button": map[string]any{"id": secretID, "label": "Ask secret"}},
		map[string]any{"status": map[string]any{"level": "ready", "text": exportText}},
		map[string]any{"button": map[string]any{"id": exportID, "label": "Export"}},
	}
	if ask := string(pdk.GetVar(varAsk)); ask != "" {
		stack = append(stack, map[string]any{"status": map[string]any{"level": "ready", "text": ask}})
	}
	return map[string]any{"stack": stack}
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}
