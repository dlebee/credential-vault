//go:build wasip1

// Command wasm is the DigitalOcean plugin.wasm. It runs sandboxed in the
// app with the Extism ABI: exports start, stop, ui, and merge, and calls
// the app through the host function cv.
package main

import (
	"encoding/json"
	"fmt"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault  = "vault"
	varStatus = "status"
	varBusy   = "busy"
	varError  = "error"

	btnSignIn  = "do-sign-in"
	btnBox     = "do-box"
	btnCheck   = "do-check"
	btnRefresh = "do-refresh"
	btnSignOut = "do-sign-out"
)

var nextID atomic.Int64

// snapshot is the daemon status plugin.wasm remembers between ui calls.
type snapshot struct {
	SignedIn     bool      `json:"signedIn"`
	SigningIn    bool      `json:"signingIn"`
	Email        string    `json:"email"`
	Team         string    `json:"team"`
	Clusters     []cluster `json:"clusters"`
	DoctlVersion string    `json:"doctlVersion"`
	DoctlState   string    `json:"doctlState"`
	Error        string    `json:"error"`
	SignInError  string    `json:"signInError"`
}

type cluster struct {
	Name    string `json:"name"`
	Region  string `json:"region"`
	Version string `json:"version"`
	Added   bool   `json:"added"`
}

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

// start remembers the vault and loads the DigitalOcean status.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	if err := loadStatus(); err != nil {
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
	pdk.SetVar(varStatus, nil)
	pdk.SetVar(varBusy, nil)
	pdk.SetVar(varError, nil)
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the DigitalOcean tab. Clicks start daemon work and return a
// progress view; a notify event applies the finished status.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	switch ev.Kind {
	case protocol.UIOpen:
		if string(pdk.GetVar(varBusy)) == "" {
			if err := loadStatus(); err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
			}
		}
	case protocol.UIClick:
		switch ev.ID {
		case btnSignIn, btnBox:
			if err := signIn(ev.ID == btnBox); err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
				pdk.SetVar(varBusy, nil)
			}
		case btnCheck, btnRefresh:
			if err := startRefresh(); err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
				pdk.SetVar(varBusy, nil)
			}
		case btnSignOut:
			if err := startSignOut(); err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
				pdk.SetVar(varBusy, nil)
			}
		}
	case protocol.UINotify:
		applyNotify(ev)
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

// signIn asks for the token in the secure prompt, or with box in the
// throwaway login box. A box answers "opened": the token reaches the
// daemon when it is sent there, and the daemon signs in and notifies.
func signIn(box bool) error {
	result, err := askSecret(box)
	if err != nil {
		return err
	}
	switch result {
	case "cancelled", "opened":
		return loadStatus()
	case "unavailable":
		return fmt.Errorf("the throwaway browser is not installed")
	}
	if result != "delivered" {
		return fmt.Errorf("askSecret result %q", result)
	}
	if err := notifyAudit("signed in", map[string]string{"plugin": "digitalocean"}); err != nil {
		return err
	}
	if err := notifyLog("DigitalOcean token delivered to the vault"); err != nil {
		return err
	}
	pdk.SetVar(varBusy, []byte("Signing in to DigitalOcean…"))
	pdk.SetVar(varError, nil)
	return nil
}

func startRefresh() error {
	pdk.SetVar(varBusy, []byte("Checking DigitalOcean…"))
	pdk.SetVar(varError, nil)
	_, err := daemonCall("refresh", nil)
	return err
}

func startSignOut() error {
	pdk.SetVar(varBusy, []byte("Signing out of DigitalOcean…"))
	pdk.SetVar(varError, nil)
	if _, err := daemonCall("signOut", nil); err != nil {
		return err
	}
	return notifyAudit("signed out", map[string]string{"plugin": "digitalocean"})
}

func applyNotify(ev protocol.UIParams) {
	pdk.SetVar(varBusy, nil)
	if len(ev.Params) > 0 {
		var st snapshot
		if err := json.Unmarshal(ev.Params, &st); err == nil && (st.DoctlState != "" || st.SignInError != "" || st.Error != "" || st.SignedIn || st.SigningIn) {
			applyStatus(ev.Params, st)
			return
		}
	}
	if err := loadStatus(); err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
}

func applyStatus(raw json.RawMessage, st snapshot) {
	pdk.SetVar(varStatus, raw)
	pdk.SetVar(varError, nil)
	if st.Error != "" {
		pdk.SetVar(varError, []byte(st.Error))
	}
}

func loadStatus() error {
	raw, err := daemonCall("status", nil)
	if err != nil {
		return err
	}
	var st snapshot
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	applyStatus(raw, st)
	if st.SigningIn {
		pdk.SetVar(varBusy, []byte("Signing in to DigitalOcean…"))
	}
	return nil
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

func askSecret(box bool) (string, error) {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "askSecret", map[string]any{
		"daemon":  "cli",
		"channel": "secret",
		"reason":  "DigitalOcean needs an API token for this vault",
		"label":   "API token",
		// Where tokens are made: the throwaway login box opens it.
		"url": "https://cloud.digitalocean.com/account/api/tokens",
		"box": box,
	})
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
		return "", fmt.Errorf("%s", resp.Error.Message)
	}
	var result struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(resp.Result, &result); err != nil {
		return "", err
	}
	return result.Result, nil
}

func notifyAudit(event string, fields map[string]string) error {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{
		Event:  event,
		Fields: fields,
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

func notifyLog(message string) error {
	note, err := protocol.NewNotification(protocol.MethodLog, protocol.LogParams{
		Level:   protocol.LevelInfo,
		Message: message,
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

func view() map[string]any {
	if busy := string(pdk.GetVar(varBusy)); busy != "" {
		return map[string]any{
			"stack": []any{
				map[string]any{"status": map[string]any{"level": "warning", "text": busy}},
				map[string]any{"progress": map[string]any{"value": 0, "label": busy}},
			},
		}
	}
	var st snapshot
	if raw := pdk.GetVar(varStatus); len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	errText := string(pdk.GetVar(varError))
	if errText != "" && !st.SignedIn {
		return errorView(errText, st)
	}
	if !st.SignedIn {
		return signedOutView(st)
	}
	return signedInView(st)
}

func signedOutView(st snapshot) map[string]any {
	stack := []any{}
	if st.SignInError != "" {
		stack = append(stack, map[string]any{"status": map[string]any{"level": "error", "text": st.SignInError}})
	}
	stack = append(stack,
		map[string]any{"status": map[string]any{"level": "warning", "text": "Not signed in to DigitalOcean in this vault."}},
		map[string]any{"text": map[string]any{
			"value": "DigitalOcean signs in with an API token. Create one in DigitalOcean (API → Tokens), then paste it here. It goes straight into this vault.",
		}},
		map[string]any{"row": signInButtons(btnSignIn, btnBox, btnCheck)},
	)
	return map[string]any{"stack": stack}
}

func signedInView(st snapshot) map[string]any {
	email := st.Email
	if email == "" {
		email = "DigitalOcean"
	}
	items := []any{
		map[string]any{"key": "Account", "value": email},
	}
	if st.Team != "" {
		items = append(items, map[string]any{"key": "Team", "value": st.Team})
	}
	rows := make([]any, 0, len(st.Clusters))
	for _, c := range st.Clusters {
		kube := "—"
		if c.Added {
			kube = "added"
		}
		id := c.Name
		if id == "" {
			id = "cluster"
		}
		rows = append(rows, map[string]any{
			"id": id,
			"cells": map[string]any{
				"name":       c.Name,
				"region":     c.Region,
				"version":    c.Version,
				"kubernetes": kube,
			},
		})
	}
	version := st.DoctlVersion
	if version == "" {
		version = "—"
	}
	state := st.DoctlState
	if state == "" {
		state = "installed"
	}
	stack := []any{
		map[string]any{"status": map[string]any{"level": "ready", "text": "Signed in as " + email}},
		map[string]any{"keyValue": map[string]any{"items": items}},
		map[string]any{"heading": map[string]any{"value": "Kubernetes clusters", "level": 3}},
		map[string]any{"table": map[string]any{
			"id": "do-clusters",
			"columns": []any{
				map[string]any{"id": "name", "label": "Cluster"},
				map[string]any{"id": "region", "label": "Region"},
				map[string]any{"id": "version", "label": "Version"},
				map[string]any{"id": "kubernetes", "label": "In Kubernetes"},
			},
			"rows":       rows,
			"select":     "none",
			"sortable":   false,
			"searchable": false,
			"empty":      "No Kubernetes clusters",
		}},
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": btnRefresh, "label": "Refresh"}},
			map[string]any{"button": map[string]any{"id": btnSignOut, "label": "Sign out"}},
		}},
		map[string]any{"heading": map[string]any{"value": "Tools", "level": 3}},
		map[string]any{"table": map[string]any{
			"id": "do-tools",
			"columns": []any{
				map[string]any{"id": "tool", "label": "Tool"},
				map[string]any{"id": "version", "label": "Version"},
				map[string]any{"id": "state", "label": "State"},
			},
			"rows": []any{
				map[string]any{"id": "doctl", "cells": map[string]any{"tool": "doctl", "version": version, "state": state}},
			},
			"select":     "none",
			"sortable":   false,
			"searchable": false,
		}},
		map[string]any{"text": map[string]any{"value": "Reaches only api.digitalocean.com.", "tone": "muted"}},
	}
	if errText := string(pdk.GetVar(varError)); errText != "" {
		stack = append([]any{map[string]any{"status": map[string]any{"level": "error", "text": errText}}}, stack...)
	}
	return map[string]any{"stack": stack}
}

func errorView(errText string, st snapshot) map[string]any {
	version := st.DoctlVersion
	if version == "" {
		version = "—"
	}
	state := st.DoctlState
	if state == "" {
		state = "missing"
	}
	return map[string]any{
		"stack": []any{
			map[string]any{"status": map[string]any{"level": "error", "text": errText}},
			map[string]any{"button": map[string]any{"id": btnCheck, "label": "Check again"}},
			map[string]any{"heading": map[string]any{"value": "Tools", "level": 3}},
			map[string]any{"table": map[string]any{
				"id": "do-tools",
				"columns": []any{
					map[string]any{"id": "tool", "label": "Tool"},
					map[string]any{"id": "version", "label": "Version"},
					map[string]any{"id": "state", "label": "State"},
				},
				"rows": []any{
					map[string]any{"id": "doctl", "cells": map[string]any{"tool": "doctl", "version": version, "state": state}},
				},
				"select":     "none",
				"sortable":   false,
				"searchable": false,
			}},
		},
	}
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}

// loginBoxAvailable asks the app whether the throwaway login box is
// installed; the box button shows only then.
func loginBoxAvailable() bool {
	req, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), "loginBox", map[string]any{})
	if err != nil {
		return false
	}
	reply, err := callHost(req)
	if err != nil {
		return false
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return false
	}
	resp, err := msg.Response()
	if err != nil || resp.Error != nil {
		return false
	}
	var out struct {
		Available bool `json:"available"`
	}
	return json.Unmarshal(resp.Result, &out) == nil && out.Available
}

// signInButtons: the secure prompt, the throwaway browser when it is
// installed, and Check again.
func signInButtons(signIn, box, check string) []any {
	row := []any{map[string]any{"button": map[string]any{"id": signIn, "label": "Sign in with a token…"}}}
	if loginBoxAvailable() {
		row = append(row, map[string]any{"button": map[string]any{"id": box, "label": "Create one in a throwaway browser"}})
	}
	return append(row, map[string]any{"button": map[string]any{"id": check, "label": "Check again"}})
}
