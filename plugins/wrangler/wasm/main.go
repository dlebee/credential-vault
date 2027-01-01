//go:build wasip1

// Command wasm is the Wrangler plugin.wasm. It runs sandboxed in the app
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

	btnSignIn  = "wrangler-sign-in"
	btnCancel  = "wrangler-cancel"
	btnRefresh = "wrangler-refresh"
	btnSignOut = "wrangler-sign-out"
	switchID   = "wrangler-terminal"
)

var nextID atomic.Int64

// status is the daemon's, remembered between ui calls.
type status struct {
	SignedIn bool     `json:"signedIn"`
	Busy     bool     `json:"busy"`
	Email    string   `json:"email"`
	Accounts []string `json:"accounts"`
	Error    string   `json:"error"`
	SignIn   struct {
		Code        string `json:"code"`
		URL         string `json:"url"`
		ExpiresAt   string `json:"expiresAt"`
		NextCheckAt string `json:"nextCheckAt"`
		Every       int    `json:"every"`
		Error       string `json:"error"`
	} `json:"signIn"`
}

// hookup is the app's answer about wrangler in Terminal.
type hookup struct {
	// State is on or off. An app before 0.19 has one switch for all vaults, and
	// says other when it is on for another one.
	State string `json:"state"`
	Vault string `json:"vault"`
	File  string `json:"file"`
	// PerVault says that each vault has its own switch, and Placeholder is then
	// what the terminals send: the app makes it, the same for every vault.
	PerVault    bool   `json:"perVault"`
	Placeholder string `json:"placeholder"`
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
		} else {
			_ = macHookup("get", "")
		}
	case protocol.UIClick:
		pdk.SetVar(varError, nil)
		switch ev.ID {
		case btnSignIn:
			keep(change("signIn"))
		case btnCancel:
			keep(change("cancel"))
		case btnRefresh:
			_, err := daemonCall("refresh", tree{})
			if err == nil {
				pdk.SetVar(varBusy, []byte("Checking with Cloudflare…"))
			}
			keep(err)
		case btnSignOut:
			err := change("signOut")
			if err == nil {
				audit("signed out")
				// The placeholder ended with the sign-in, so terminals must
				// not be sent here with it any longer.
				if switchState() == "on" {
					err = setWrangler(false)
				}
			}
			keep(err)
		}
	case protocol.UIToggle:
		pdk.SetVar(varError, nil)
		if ev.ID == switchID && ev.On != nil {
			keep(setWrangler(*ev.On))
		}
	case protocol.UINotify:
		pdk.SetVar(varBusy, nil)
		was := saved()
		keep(load())
		if was.SignIn.Code != "" && saved().SignedIn {
			audit("signed in")
		}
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
	// The switch first: wrangler in a terminal may be waiting for it, and the
	// status may ask Cloudflare. The switch is hidden when this fails.
	_ = macHookup("get", "")
	raw, err := daemonCall("status", tree{})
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
	return nil
}

// change calls a daemon method that answers with the new status.
func change(method string) error {
	raw, err := daemonCall(method, tree{})
	if err == nil {
		pdk.SetVar(varStatus, raw)
	}
	return err
}

// saved is the status the last call left.
func saved() status {
	var st status
	if raw := pdk.GetVar(varStatus); len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	return st
}

// setWrangler has the app let wrangler use this vault, or stop doing so. The
// app asks for approval and does the edit.
func setWrangler(on bool) error {
	if !on {
		return macHookup("off", "")
	}
	if err := macHookup("get", ""); err != nil || switchState() == "on" {
		return err
	}
	if hooked().PerVault {
		return macHookup("on", "")
	}
	// An earlier app takes the vault's placeholder, a new one each time; one
	// that is on already keeps the one the terminals have.
	token, err := daemonToken("macSetup")
	if err != nil {
		return err
	}
	return macHookup("on", token)
}

// daemonToken is the placeholder a daemon method answers with.
func daemonToken(method string) (string, error) {
	raw, err := daemonCall(method, tree{})
	if err != nil {
		return "", err
	}
	var got struct {
		Token string `json:"token"`
	}
	err = json.Unmarshal(raw, &got)
	return got.Token, err
}

// macHookup asks the app to read, turn on or turn off wrangler in Terminal,
// and tells the daemon what the state is now: the daemon takes the
// placeholder only while the switch is on for this vault.
func macHookup(op, token string) error {
	if op == "get" {
		// What the vault has shows the app that it was on before the app gave
		// each vault its own switch.
		token, _ = daemonToken("macHeld")
	}
	raw, err := hostRequest("macHookup", tree{"op": op, "token": token, "follow": true})
	if err != nil {
		return fmt.Errorf("wrangler in Terminal: %w", err)
	}
	pdk.SetVar(varSwitch, raw)
	_, err = daemonCall("macSwitch", tree{"on": switchState() == "on", "token": hooked().Placeholder})
	return err
}

// hooked is what the app last said about the switch.
func hooked() hookup {
	var h hookup
	_ = json.Unmarshal(pdk.GetVar(varSwitch), &h)
	return h
}

// switchState is on, off or other, as the app last said it.
func switchState() string { return hooked().State }

func view() tree {
	if busy := string(pdk.GetVar(varBusy)); busy != "" {
		return tree{"stack": []any{
			tree{"status": tree{"level": "warning", "text": busy}},
			tree{"progress": tree{"value": 0, "label": busy}},
		}}
	}
	st := saved()
	var stack []any
	for _, text := range []string{string(pdk.GetVar(varError)), st.Error, st.SignIn.Error} {
		if text != "" {
			stack = append(stack, tree{"status": tree{"level": "error", "text": text}})
		}
	}
	if in := st.SignIn; in.Code != "" {
		return tree{"stack": append(stack,
			tree{"status": tree{"level": "warning", "text": "Approve the sign-in on Cloudflare's page."}},
			tree{"deviceCode": tree{"url": in.URL, "code": in.Code, "expiresAt": in.ExpiresAt, "nextCheckAt": in.NextCheckAt, "every": in.Every}},
			tree{"row": []any{button(btnCancel, "Cancel")}},
		)}
	}
	if !st.SignedIn {
		return tree{"stack": append(stack,
			tree{"status": tree{"level": "warning", "text": "wrangler is not signed in in this vault."}},
			tree{"text": tree{"value": "Sign in on Cloudflare's own page, as wrangler login does. Cloudflare shows the request as Wrangler and lists what it may do. The login goes straight into this vault."}},
			tree{"row": []any{button(btnSignIn, "Sign in to Cloudflare"), button(btnRefresh, "Check again")}},
		)}
	}
	if st.Error == "" {
		stack = append(stack, tree{"status": tree{"level": "ready", "text": "Signed in to Cloudflare"}})
	}
	dash := func(s string) string {
		if s == "" {
			return "—"
		}
		return s
	}
	stack = append(stack, tree{"keyValue": tree{"items": []any{
		tree{"key": "User", "value": dash(st.Email)},
		tree{"key": "Accounts", "value": dash(strings.Join(st.Accounts, ", "))},
	}}})
	stack = append(stack, wranglerSection()...)
	return tree{"stack": append(stack,
		tree{"row": []any{button(btnRefresh, "Refresh"), button(btnSignOut, "Sign out")}},
		tree{"text": tree{"value": "Reaches only api.cloudflare.com and dash.cloudflare.com.", "tone": "muted"}},
	)}
}

// wranglerSection is the switch for wrangler on the computer.
func wranglerSection() []any {
	var h hookup
	if json.Unmarshal(pdk.GetVar(varSwitch), &h) != nil || h.State == "" {
		return nil
	}
	vault := string(pdk.GetVar(varVault))
	hint := "Off: wrangler uses your own Cloudflare login. On adds two settings to " + h.File + ", for new Terminal windows. The sign-in stays in the vault."
	switch h.State {
	case "on":
		hint = "New Terminal windows use " + vault + " for wrangler, npx wrangler and npm scripts. While " + vault + " is locked, wrangler says so. Switch off to use your own Cloudflare login; signing out here switches it off too."
	case "other":
		hint = "Vault " + h.Vault + " is used now. On moves it to " + vault + ", for new Terminal windows."
	}
	if h.PerVault {
		hint = "Off: wrangler in Terminal does not use " + vault + ". On adds two settings to " + h.File + ", for new Terminal windows. The sign-in stays in the vault."
		if h.State == "on" {
			hint = "wrangler, npx wrangler and npm scripts in Terminal use " + vault + " while it is open. With several such vaults open, the top one in All vaults is used. With none open, wrangler says so. Your own Cloudflare login is used again when this is off in every vault; signing out here switches it off."
		}
	}
	return []any{tree{"section": tree{
		"title": "On this Mac",
		"children": []any{tree{"switch": tree{
			"id":    switchID,
			"label": "Use this sign-in for wrangler in Terminal",
			"value": h.State == "on",
			"hint":  hint,
		}}},
	}}}
}

func button(id, label string) tree { return tree{"button": tree{"id": id, "label": label}} }

func daemonCall(method string, params tree) (json.RawMessage, error) {
	call, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), method, params)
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
		Event: event, Fields: map[string]string{"plugin": "wrangler"}})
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
