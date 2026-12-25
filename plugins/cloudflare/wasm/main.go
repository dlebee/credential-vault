//go:build wasip1

// Command wasm is the Cloudflare plugin.wasm. It runs sandboxed in the app
// with the Extism ABI: exports start, stop, ui and merge, and calls the app
// through the host function cv.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault  = "vault"
	varStatus = "status"
	varBusy   = "busy"
	varError  = "error"
	varSwitch = "switch"

	btnSignIn  = "cloudflare-sign-in"
	btnBox     = "cloudflare-box"
	btnRefresh = "cloudflare-refresh"
	btnSignOut = "cloudflare-sign-out"
	wranglerID = "cloudflare-wrangler"
)

// tokenURL opens Cloudflare's page for a new token with the permissions of its
// own "Edit Cloudflare Workers" template filled in: Workers scripts, KV, routes
// and R2, and reading the account's name. The person can add D1, Pages and
// others there.
var tokenURL = func() string {
	var keys []string
	for _, p := range [][2]string{{"workers_scripts", "edit"}, {"workers_kv_storage", "edit"}, {"workers_routes", "edit"},
		{"workers_r2", "edit"}, {"account_settings", "read"}} {
		keys = append(keys, "%7B%22key%22:%22"+p[0]+"%22%2C%22type%22:%22"+p[1]+"%22%7D")
	}
	return "https://dash.cloudflare.com/profile/api-tokens?permissionGroupKeys=%5B" + strings.Join(keys, "%2C") + "%5D&accountId=%2A&zoneId=all&name=wrangler"
}()

var nextID atomic.Int64

// status is the daemon's, remembered between ui calls.
type status struct {
	SignedIn    bool     `json:"signedIn"`
	Busy        bool     `json:"busy"`
	Accounts    []string `json:"accounts"`
	Expires     string   `json:"expires"`
	Error       string   `json:"error"`
	SignInError string   `json:"signInError"`
}

// hookup is the app's answer about wrangler in Terminal.
type hookup struct {
	State string `json:"state"` // on, off, or other: on for another vault
	Vault string `json:"vault"`
	File  string `json:"file"`
}

type tree = map[string]any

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
	keep(load())
	return answer(tree{})
}

//go:wasmexport stop
func stop() int32 {
	for _, v := range []string{varVault, varStatus, varBusy, varError, varSwitch} {
		pdk.SetVar(v, nil)
	}
	return answer(tree{})
}

// merge is exported because the host requires it. This plugin has no exports.
//
//go:wasmexport merge
func merge() int32 { return answer(map[string]string{"contentBase64": ""}) }

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	switch ev.Kind {
	case protocol.UIOpen:
		if len(pdk.GetVar(varBusy)) == 0 {
			keep(load())
		}
	case protocol.UIClick:
		pdk.SetVar(varError, nil)
		switch ev.ID {
		case btnSignIn, btnBox:
			keep(signIn(ev.ID == btnBox))
		case btnRefresh:
			_, err := daemonCall("refresh")
			if err == nil {
				pdk.SetVar(varBusy, []byte("Checking with Cloudflare…"))
			}
			keep(err)
		case btnSignOut:
			raw, err := daemonCall("signOut")
			if err == nil {
				pdk.SetVar(varStatus, raw)
				audit("signed out")
			}
			keep(err)
		}
	case protocol.UIToggle:
		pdk.SetVar(varError, nil)
		if ev.ID == wranglerID && ev.On != nil {
			keep(setWrangler(*ev.On))
		}
	case protocol.UINotify:
		pdk.SetVar(varBusy, nil)
		keep(load())
	}
	return answer(view())
}

// keep remembers an error for the next view.
func keep(err error) {
	if err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
}

func load() error {
	pdk.SetVar(varError, nil)
	raw, err := daemonCall("status")
	if err != nil {
		return err
	}
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	pdk.SetVar(varStatus, raw)
	if st.Busy {
		pdk.SetVar(varBusy, []byte("Checking with Cloudflare…"))
	}
	_ = macHookup(map[string]string{"op": "get"}) // the switch is hidden when this fails
	return nil
}

// signIn asks for the token in the app's own prompt, or with box in the
// throwaway browser. The token goes straight to the daemon.
func signIn(box bool) error {
	raw, err := hostRequest("askSecret", tree{
		"daemon":  "cli",
		"channel": "secret",
		"reason":  "Cloudflare needs an API token for this vault",
		"label":   "API token",
		"url":     tokenURL,
		"box":     box,
	})
	if err != nil {
		return err
	}
	var out struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return err
	}
	switch out.Result {
	case "cancelled", "opened":
		return nil
	case "unavailable":
		return errors.New("the throwaway browser is not installed")
	case "delivered":
		audit("signed in")
		pdk.SetVar(varBusy, []byte("Signing in to Cloudflare…"))
		return nil
	}
	return fmt.Errorf("askSecret result %q", out.Result)
}

// setWrangler has the app point wrangler at this vault, or stop doing so. The
// app asks for approval and does the edit.
func setWrangler(on bool) error {
	if !on {
		return macHookup(map[string]string{"op": "off"})
	}
	raw, err := daemonCall("macSetup")
	if err != nil {
		return err
	}
	var setup struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(raw, &setup); err != nil {
		return err
	}
	return macHookup(map[string]string{"op": "on", "token": setup.Token})
}

func macHookup(params map[string]string) error {
	raw, err := hostRequest("macHookup", params)
	if err != nil {
		return fmt.Errorf("wrangler in Terminal: %w", err)
	}
	pdk.SetVar(varSwitch, raw)
	return nil
}

func view() tree {
	if busy := string(pdk.GetVar(varBusy)); busy != "" {
		return tree{"stack": []any{
			tree{"status": tree{"level": "warning", "text": busy}},
			tree{"progress": tree{"value": 0, "label": busy}},
		}}
	}
	var st status
	if raw := pdk.GetVar(varStatus); len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	var stack []any
	for _, text := range []string{string(pdk.GetVar(varError)), st.Error, st.SignInError} {
		if text != "" {
			stack = append(stack, tree{"status": tree{"level": "error", "text": text}})
		}
	}
	if !st.SignedIn {
		buttons := []any{button(btnSignIn, "Sign in with a token…")}
		if boxAvailable() {
			buttons = append(buttons, button(btnBox, "Create one in a throwaway browser"))
		}
		return tree{"stack": append(stack,
			tree{"status": tree{"level": "warning", "text": "Not signed in to Cloudflare in this vault."}},
			tree{"text": tree{"value": "Cloudflare signs in with an API token. Create one in Cloudflare (My Profile → API Tokens, the Edit Cloudflare Workers template), then paste it here. It goes straight into this vault."}},
			tree{"row": append(buttons, button(btnRefresh, "Check again"))},
		)}
	}
	who := "Signed in to Cloudflare"
	if len(st.Accounts) == 1 {
		who = "Signed in to " + st.Accounts[0]
	}
	if st.Error == "" {
		stack = append(stack, tree{"status": tree{"level": "ready", "text": who}})
	}
	accounts := strings.Join(st.Accounts, ", ")
	if accounts == "" {
		accounts = "the token may not list them"
	}
	expires := st.Expires
	if expires == "" {
		expires = "never"
	}
	if st.Error != "" && len(st.Accounts) == 0 {
		accounts, expires = "—", "—"
	}
	stack = append(stack, tree{"keyValue": tree{"items": []any{
		tree{"key": "Accounts", "value": accounts},
		tree{"key": "Token expires", "value": expires},
	}}})
	stack = append(stack, wranglerSection()...)
	return tree{"stack": append(stack,
		tree{"row": []any{button(btnRefresh, "Refresh"), button(btnSignOut, "Sign out")}},
		tree{"text": tree{"value": "Reaches only api.cloudflare.com.", "tone": "muted"}},
	)}
}

// wranglerSection is the switch for wrangler on the computer.
func wranglerSection() []any {
	var h hookup
	if json.Unmarshal(pdk.GetVar(varSwitch), &h) != nil || h.State == "" {
		return nil
	}
	vault := string(pdk.GetVar(varVault))
	hint := "Off: wrangler uses your own Cloudflare login. On adds two settings to " + h.File + ", for new Terminal windows. The token stays in the vault."
	switch h.State {
	case "on":
		hint = "New Terminal windows use " + vault + " for wrangler, npx wrangler and npm scripts. While " + vault + " is locked, wrangler says so. Switch off to use your own Cloudflare login."
	case "other":
		hint = "Vault " + h.Vault + " is used now. On moves it to " + vault + ", for new Terminal windows."
	}
	return []any{tree{"section": tree{
		"title": "On this Mac",
		"children": []any{tree{"switch": tree{
			"id":    wranglerID,
			"label": "Use this sign-in for wrangler in Terminal",
			"value": h.State == "on",
			"hint":  hint,
		}}},
	}}}
}

func button(id, label string) tree { return tree{"button": tree{"id": id, "label": label}} }

// boxAvailable asks the app whether the throwaway browser is installed.
func boxAvailable() bool {
	raw, err := hostRequest("loginBox", tree{})
	var out struct {
		Available bool `json:"available"`
	}
	return err == nil && json.Unmarshal(raw, &out) == nil && out.Available
}

func daemonCall(method string) (json.RawMessage, error) {
	call, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), method, tree{})
	if err != nil {
		return nil, err
	}
	return hostRequest(protocol.MethodDaemon, protocol.DaemonParams{Daemon: "cli", Call: call})
}

// hostRequest sends one request to the app and returns its result.
func hostRequest(method string, params any) (json.RawMessage, error) {
	req, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), method, params)
	if err != nil {
		return nil, err
	}
	reply, err := callHost(req)
	if err != nil {
		return nil, err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return nil, err
	}
	resp, err := msg.Response()
	if err != nil {
		return nil, err
	}
	if resp.Error != nil {
		return nil, errors.New(resp.Error.Message)
	}
	return resp.Result, nil
}

func audit(event string) {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{
		Event: event, Fields: map[string]string{"plugin": "cloudflare"}})
	if err == nil {
		_, _ = callHost(note)
	}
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
	return found.ReadBytes(), nil
}

func answer(v any) int32 {
	if err := pdk.OutputJSON(v); err != nil {
		return fail(err)
	}
	return 0
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}
