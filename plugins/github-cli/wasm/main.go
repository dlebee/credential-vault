//go:build wasip1

// Command wasm is the GitHub CLI plugin.wasm. It runs sandboxed in the app
// with the Extism ABI: exports start, stop, ui, and merge, and calls the
// app through the host function cv.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault    = "vault"
	varAPI      = "api"
	varExports  = "exports"
	varWritten  = "ghExport"
	varMacOff   = "macOff"
	varStatus   = "status"
	varSelected = "selected"
	varError    = "error"

	btnSignIn        = "github-sign-in"
	btnSignInAnother = "github-sign-in-another"
	btnRefresh       = "github-refresh"
	btnUse           = "github-use"
	btnSignOut       = "github-sign-out"
	btnCancel        = "github-cancel"
	tableAccounts    = "github-accounts"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

// start records the vault and reads gh's current sign-in.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	pdk.SetVar(varExports, []byte(params.Exports))
	if ch, ok := params.Channels["api"]; ok {
		pdk.SetVar(varAPI, []byte(ch.Address))
	}
	v, storeErr := storeGet(storeMacOff)
	if v == "1" || storeErr != nil { // a setting that cannot be read is not taken as on
		pdk.SetVar(varMacOff, []byte("1"))
	} else {
		pdk.SetVar(varMacOff, nil)
	}
	err := refreshStatus()
	if err == nil {
		err = storeErr
	}
	if err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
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
	pdk.SetVar(varVault, nil)
	pdk.SetVar(varAPI, nil)
	pdk.SetVar(varExports, nil)
	pdk.SetVar(varWritten, nil)
	pdk.SetVar(varMacOff, nil)
	pdk.SetVar(varStatus, nil)
	pdk.SetVar(varSelected, nil)
	pdk.SetVar(varError, nil)
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the GitHub CLI tab. Clicks talk to the cli daemon.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	pdk.SetVar(varError, nil)
	switch ev.Kind {
	case protocol.UIOpen:
		if err := refreshStatus(); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
		}
	case protocol.UISelect:
		if ev.ID == tableAccounts && len(ev.Rows) > 0 {
			pdk.SetVar(varSelected, []byte(ev.Rows[0]))
		} else if ev.ID == tableAccounts {
			pdk.SetVar(varSelected, nil)
		}
	case protocol.UIClick:
		if err := handleClick(ev.ID); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
		}
	case protocol.UINotify:
		// The daemon says the sign-in ended: read the status again.
		if err := refreshStatus(); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
		}
	case protocol.UIToggle:
		if ev.ID == "gh-on-mac" && ev.On != nil {
			if err := setMacOn(*ev.On); err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
			}
		}
	}
	tree := view()
	if err := pdk.OutputJSON(tree); err != nil {
		return fail(err)
	}
	return 0
}

// merge is exported because the host requires it. This plugin has no exports.
//
//go:wasmexport merge
func merge() int32 {
	if err := pdk.OutputJSON(map[string]string{"contentBase64": ""}); err != nil {
		return fail(err)
	}
	return 0
}

func handleClick(id string) error {
	switch id {
	case btnSignIn, btnSignInAnother:
		if _, err := daemonCall("login", nil); err != nil {
			_ = refreshStatus()
			return err
		}
		_ = notifyAudit("github.login.started", nil)
		return refreshStatus()
	case btnCancel:
		if _, err := daemonCall("loginCancel", nil); err != nil {
			return err
		}
		return refreshStatus()
	case btnRefresh:
		return refreshStatus()
	case btnUse:
		user := selectedUser()
		if user == "" {
			return fmt.Errorf("select an account first")
		}
		if _, err := daemonCall("switch", map[string]string{"user": user, "host": "github.com"}); err != nil {
			return err
		}
		_ = notifyAudit("github.account.switched", map[string]string{"user": user})
		return refreshStatus()
	case btnSignOut:
		user := selectedUser()
		params := map[string]string{"host": "github.com"}
		if user != "" {
			params["user"] = user
		}
		if _, err := daemonCall("logout", params); err != nil {
			return err
		}
		_ = notifyAudit("github.logout", map[string]string{"user": user})
		pdk.SetVar(varSelected, nil)
		return refreshStatus()
	default:
		return refreshStatus()
	}
}

func selectedUser() string {
	if s := string(pdk.GetVar(varSelected)); s != "" {
		return s
	}
	st := loadStatus()
	return st.Active
}

type daemonStatus struct {
	SignedIn bool            `json:"signedIn"`
	Active   string          `json:"active"`
	Accounts []daemonAccount `json:"accounts"`
	Login    daemonLogin     `json:"login"`
}

type daemonAccount struct {
	Login  string   `json:"login"`
	Host   string   `json:"host"`
	Active bool     `json:"active"`
	Scopes []string `json:"scopes"`
}

type daemonLogin struct {
	State       string `json:"state"`
	Code        string `json:"code"`
	URL         string `json:"url"`
	Error       string `json:"error"`
	ExpiresAt   string `json:"expiresAt"`
	NextCheckAt string `json:"nextCheckAt"`
	Every       int    `json:"every"`
}

func refreshStatus() error {
	// The switch first: gh in a terminal may be waiting for it, and the
	// status takes gh a moment.
	told := tellSwitch()
	raw, err := daemonCall("status", nil)
	if err != nil {
		return err
	}
	pdk.SetVar(varStatus, raw)
	if err := writeGHConfig(); err != nil {
		return err
	}
	return told
}

// tellSwitch tells the daemon whether gh on the Mac may use this vault.
// The daemon serves gh's socket only while it is told so.
func tellSwitch() error {
	_, err := daemonCall("macSwitch", map[string]bool{"on": string(pdk.GetVar(varMacOff)) != "1"})
	return err
}

// ghLogin matches a GitHub login, so it is safe in YAML as is.
var ghLogin = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)

// writeGHConfig writes the GH_CONFIG_DIR for gh on the Mac: config.yml
// points gh at the api channel's socket, hosts.yml names the active login
// with a placeholder token. The vault's proxy replaces the placeholder,
// so no token is ever on the Mac. Rewritten only when it changes.
func writeGHConfig() error {
	sock := string(pdk.GetVar(varAPI))
	vault := string(pdk.GetVar(varVault))
	if sock == "" || vault == "" || strings.ContainsAny(sock, "\"\n\r") {
		return nil
	}
	if string(pdk.GetVar(varMacOff)) == "1" {
		// Switched off: empty files. The app links gh on the Mac only to a
		// vault whose config.yml has content, so gh stays on your own login.
		if string(pdk.GetVar(varWritten)) == "off" {
			return nil
		}
		if err := exportFile("gh/"+vault+"/config.yml", nil); err != nil {
			return err
		}
		if err := exportFile("gh/"+vault+"/hosts.yml", nil); err != nil {
			return err
		}
		pdk.SetVar(varWritten, []byte("off"))
		return nil
	}
	user := loadStatus().Active
	if !ghLogin.MatchString(user) {
		user = "vault-" + vault
	}
	config := "# Written by Credential Vault for vault " + vault + ". gh sends its requests\n" +
		"# through the vault, which adds the real token; hosts.yml holds a placeholder.\n" +
		"version: \"1\"\n" +
		"git_protocol: https\n" +
		"http_unix_socket: \"" + sock + "\"\n"
	hosts := "github.com:\n" +
		"    users:\n" +
		"        " + user + ":\n" +
		"            oauth_token: cv-vault-placeholder\n" +
		"    oauth_token: cv-vault-placeholder\n" +
		"    user: " + user + "\n" +
		"    git_protocol: https\n"
	if string(pdk.GetVar(varWritten)) == config+hosts {
		return nil
	}
	if err := exportFile("gh/"+vault+"/config.yml", []byte(config)); err != nil {
		return err
	}
	if err := exportFile("gh/"+vault+"/hosts.yml", []byte(hosts)); err != nil {
		return err
	}
	pdk.SetVar(varWritten, []byte(config+hosts))
	return nil
}

func loadStatus() daemonStatus {
	var st daemonStatus
	raw := pdk.GetVar(varStatus)
	if len(raw) == 0 {
		return st
	}
	_ = json.Unmarshal(raw, &st)
	if st.Accounts == nil {
		st.Accounts = []daemonAccount{}
	}
	return st
}

func daemonCall(method string, params any) (json.RawMessage, error) {
	id := nextID.Add(1)
	var callParams any
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		callParams = json.RawMessage(b)
	}
	call, err := protocol.NewRequest(protocol.NumberID(id), method, callParams)
	if err != nil {
		return nil, fmt.Errorf("%s request: %w", method, err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: "cli",
		Call:   call,
	})
	if err != nil {
		return nil, fmt.Errorf("daemon request: %w", err)
	}
	reply, err := callHost(req)
	if err != nil {
		return nil, fmt.Errorf("daemon: %w", err)
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return nil, fmt.Errorf("daemon reply: %w", err)
	}
	resp, err := msg.Response()
	if err != nil {
		return nil, fmt.Errorf("daemon reply: %w", err)
	}
	if resp.Error != nil {
		return nil, fmt.Errorf("daemon: %s", resp.Error.Message)
	}
	return json.RawMessage(resp.Result), nil
}

func notifyAudit(event string, fields map[string]string) error {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{
		Event:  event,
		Fields: fields,
	})
	if err != nil {
		return err
	}
	_, err = callHost(note)
	return err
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

func view() map[string]any {
	st := loadStatus()
	errText := string(pdk.GetVar(varError))
	vault := string(pdk.GetVar(varVault))
	if vault == "" {
		vault = "this vault"
	}

	if errText != "" && st.Login.State != "waiting" && st.Login.State != "starting" {
		return map[string]any{
			"stack": []any{
				map[string]any{"status": map[string]any{"level": "error", "text": errText, "fixId": btnRefresh}},
			},
		}
	}

	waiting := st.Login.State == "waiting" || st.Login.State == "starting"
	if waiting {
		stack := []any{
			map[string]any{"status": map[string]any{"level": "warning", "text": "Not signed in to GitHub in this vault."}},
			map[string]any{"button": map[string]any{"id": btnSignIn, "label": "Sign in to GitHub"}},
		}
		if st.Login.State == "starting" || st.Login.Code == "" {
			stack = append(stack,
				map[string]any{"progress": map[string]any{"value": 15, "label": "Starting GitHub sign-in"}},
			)
		} else {
			url := st.Login.URL
			if url == "" {
				url = "https://github.com/login/device"
			}
			stack = append(stack,
				map[string]any{"deviceCode": deviceCode(url, st.Login)},
				map[string]any{"text": map[string]any{"value": "Enter the code on GitHub and approve. The token stays in the vault.", "tone": "muted"}},
			)
		}
		stack = append(stack, map[string]any{"button": map[string]any{"id": btnCancel, "label": "Cancel"}})
		if st.Login.Error != "" {
			stack = append(stack, map[string]any{"text": map[string]any{"value": st.Login.Error, "tone": "error"}})
		}
		return map[string]any{"stack": stack}
	}

	if !st.SignedIn {
		stack := []any{
			map[string]any{"status": map[string]any{"level": "warning", "text": "Not signed in to GitHub in this vault."}},
			map[string]any{"button": map[string]any{"id": btnSignIn, "label": "Sign in to GitHub"}},
		}
		if st.Login.State == "error" && st.Login.Error != "" {
			stack = append(stack, map[string]any{"text": map[string]any{"value": st.Login.Error, "tone": "error"}})
		}
		return map[string]any{"stack": stack}
	}

	active := st.Active
	if active == "" && len(st.Accounts) > 0 {
		active = st.Accounts[0].Login
	}
	statusText := "Signed in to GitHub as " + active
	rows := make([]any, 0, len(st.Accounts))
	var activeScopes []string
	for _, a := range st.Accounts {
		state := ""
		if a.Active || a.Login == active {
			state = "active"
			activeScopes = a.Scopes
		}
		scopes := strings.Join(a.Scopes, ", ")
		rows = append(rows, map[string]any{
			"id": a.Login,
			"cells": map[string]string{
				"account": a.Login,
				"scopes":  scopes,
				"state":   state,
			},
		})
	}

	stack := []any{
		map[string]any{"status": map[string]any{"level": "ready", "text": statusText}},
		map[string]any{"text": map[string]any{
			"value": active + " · the token stays in " + vault,
			"tone":  "muted",
		}},
		map[string]any{"heading": map[string]any{"value": "Accounts", "level": 3}},
		map[string]any{"table": map[string]any{
			"id": tableAccounts,
			"columns": []any{
				map[string]any{"id": "account", "label": "Account"},
				map[string]any{"id": "scopes", "label": "Scopes"},
				map[string]any{"id": "state", "label": "State"},
			},
			"rows":       rows,
			"select":     "single",
			"sortable":   false,
			"searchable": false,
			"empty":      "No accounts",
		}},
	}
	if len(activeScopes) > 0 {
		badges := make([]any, 0, len(activeScopes))
		for _, sc := range activeScopes {
			badges = append(badges, map[string]any{"badge": map[string]any{"text": sc}})
		}
		stack = append(stack, map[string]any{"row": badges})
	}
	stack = append(stack,
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": btnUse, "label": "Use this one", "needs": tableAccounts}},
			map[string]any{"button": map[string]any{"id": btnSignOut, "label": "Sign out"}},
			map[string]any{"button": map[string]any{"id": btnSignInAnother, "label": "Sign in to another account…"}},
			map[string]any{"button": map[string]any{"id": btnRefresh, "label": "Refresh"}},
		}},
		map[string]any{"text": map[string]any{
			"value": "Git uses the active account for github.com when its token source is GitHub CLI.",
			"tone":  "muted",
		}},
	)
	stack = append(stack, macGhLines()...)
	if st.Login.State == "error" && st.Login.Error != "" {
		stack = append(stack, map[string]any{"text": map[string]any{"value": st.Login.Error, "tone": "error"}})
	}
	return map[string]any{"stack": stack}
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}

// deviceCode is the device-code box, with the countdown fields when the
// daemon sent them: the page shows when GitHub is asked next and when the
// code expires.
func deviceCode(url string, l daemonLogin) map[string]any {
	box := map[string]any{"url": url, "code": l.Code}
	if l.ExpiresAt != "" {
		box["expiresAt"] = l.ExpiresAt
	}
	if l.NextCheckAt != "" {
		box["nextCheckAt"] = l.NextCheckAt
	}
	if l.Every > 0 {
		box["every"] = l.Every
	}
	return box
}

// exportFile asks the host to write one exported file.
func exportFile(name string, body []byte) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodExport, protocol.ExportParams{
		Name:          name,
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
	return nil
}

// macGhLines tells the user gh on the Mac follows this vault. The app
// links ~/.config/gh to this vault's export while it is the one open vault
// with GitHub CLI, and puts the user's own folder back on lock.
func macGhLines() []any {
	vault := string(pdk.GetVar(varVault))
	if vault == "" || len(pdk.GetVar(varAPI)) == 0 {
		return []any{map[string]any{"text": map[string]any{"value": "Use gh in the vault's Shell tab.", "tone": "muted"}}}
	}
	on := string(pdk.GetVar(varMacOff)) != "1"
	hint := "While " + vault + " is open, gh in Terminal uses its sign-in; locked, your own gh login. The token stays in the vault. Clone and push go through Git's github.com route."
	if !on {
		hint = "Off: gh in Terminal always uses your own gh login. Use gh in the vault's Shell tab."
	}
	return []any{map[string]any{"switch": map[string]any{
		"id":    "gh-on-mac",
		"label": "gh in Terminal uses " + vault + "'s sign-in",
		"value": on,
		"hint":  hint,
	}}}
}

// storeMacOff remembers, per vault, that gh on the Mac is switched off.
const storeMacOff = "gh-on-mac-off"

func setMacOn(on bool) error {
	v := "1"
	if on {
		v = ""
	}
	if err := storeSet(storeMacOff, v); err != nil {
		return err
	}
	if on {
		pdk.SetVar(varMacOff, nil)
	} else {
		pdk.SetVar(varMacOff, []byte("1"))
	}
	pdk.SetVar(varWritten, nil) // write the files for the new state
	told := tellSwitch()
	if err := writeGHConfig(); err != nil {
		return err
	}
	return told
}

func storeGet(key string) (string, error) {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{Op: protocol.StoreGet, Key: key})
	if err != nil {
		return "", err
	}
	reply, err := callHost(req)
	if err != nil {
		return "", err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return "", err
	}
	resp, err := msg.Response()
	if err != nil {
		return "", err
	}
	if resp.Error != nil {
		return "", fmt.Errorf("store: %s", resp.Error.Message)
	}
	var result struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		var s string
		if err2 := json.Unmarshal(resp.Result, &s); err2 == nil {
			return s, nil
		}
		return "", err
	}
	return result.Value, nil
}

func storeSet(key, value string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{Op: protocol.StoreSet, Key: key, Value: &value})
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
		return fmt.Errorf("store: %s", resp.Error.Message)
	}
	return nil
}
