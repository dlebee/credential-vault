//go:build wasip1

// Command wasm is the Azure CLI plugin.wasm. It runs sandboxed in the app
// with the Extism ABI: exports start, stop, ui, and merge, and calls the
// app through the host function cv.
package main

import (
	"encoding/json"
	"fmt"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault   = "vault"
	varView    = "view"
	varError   = "error"
	signInID   = "azure-sign-in"
	signAgain  = "azure-sign-in-again"
	signOutID  = "azure-sign-out"
	refreshID  = "azure-refresh"
	addKubeID  = "add-kubelogin"
	dropKubeID = "remove-kubelogin"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

type daemonStatus struct {
	State               string `json:"state"`
	Account             string `json:"account"`
	Tenant              string `json:"tenant"`
	Subscriptions       []sub  `json:"subscriptions"`
	AZVersion           string `json:"azVersion"`
	KubeloginVersion    string `json:"kubeloginVersion"`
	KubeloginInstalled  bool   `json:"kubeloginInstalled"`
	KubernetesInstalled bool   `json:"kubernetesInstalled"`
	DeviceURL           string `json:"deviceURL"`
	DeviceCode          string `json:"deviceCode"`
	DeviceMessage       string `json:"deviceMessage"`
	ExpiresAt           string `json:"expiresAt"`
	NextCheckAt         string `json:"nextCheckAt"`
	Every               int    `json:"every"`
	Error               string `json:"error"`
}

type sub struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

// start remembers the vault and loads the daemon snapshot.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	if err := refresh(); err != nil {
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
	pdk.SetVar(varView, nil)
	pdk.SetVar(varError, nil)
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the Azure CLI tab. Clicks and the subscriptions form talk to
// the daemon; picking subscriptions is also stored on the host.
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
		if err := refresh(); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
		}
	case protocol.UIClick:
		if err := handleClick(ev.ID); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
		}
	case protocol.UINotify:
		// The daemon says the sign-in state changed: read it again.
		if err := refresh(); err != nil {
			pdk.SetVar(varError, []byte(err.Error()))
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
	case signInID, signAgain:
		if _, err := daemonCall("login", nil); err != nil {
			return err
		}
		_ = notifyAudit("azure.login", nil)
		_ = notifyLog("started Azure device-code sign-in")
		return refresh()
	case signOutID:
		if _, err := daemonCall("logout", nil); err != nil {
			return err
		}
		_ = notifyAudit("azure.logout", nil)
		return refresh()
	case refreshID:
		// Refresh asks az again instead of the daemon's cached answer.
		if _, err := daemonCall("status", json.RawMessage(`{"fresh":true}`)); err != nil {
			return err
		}
		return refresh()
	case addKubeID:
		if err := toolCall(protocol.MethodAddTool, "kubelogin"); err != nil {
			return err
		}
		_ = notifyAudit("azure.addTool", map[string]string{"tool": "kubelogin"})
		// Ask the daemon again, not its cached answer: kubelogin is new.
		if _, err := daemonCall("status", json.RawMessage(`{"fresh":true}`)); err != nil {
			return err
		}
		return refresh()
	case dropKubeID:
		// Takes kubelogin out of the vault (Touch ID); az stays signed in.
		if err := toolCall(protocol.MethodRemoveTool, "kubelogin"); err != nil {
			return err
		}
		if _, err := daemonCall("status", json.RawMessage(`{"fresh":true}`)); err != nil {
			return err
		}
		return refresh()
	default:
		return refresh()
	}
}

func refresh() error {
	raw, err := daemonCall("status", nil)
	if err != nil {
		return err
	}
	pdk.SetVar(varView, raw)
	var st daemonStatus
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	return nil
}

func daemonCall(method string, params json.RawMessage) ([]byte, error) {
	id := nextID.Add(1)
	if len(params) == 0 {
		params = json.RawMessage(`{}`)
	}
	call, err := protocol.NewRequest(protocol.NumberID(id), method, params)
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
	return resp.Result, nil
}

func storeGet(key string) (string, error) {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{
		Op:  protocol.StoreGet,
		Key: key,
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
		return "", fmt.Errorf("store: %s", resp.Error.Message)
	}
	var result struct {
		Value string `json:"value"`
	}
	if len(resp.Result) > 0 && string(resp.Result) != "{}" && string(resp.Result) != "null" {
		if err := json.Unmarshal(resp.Result, &result); err != nil {
			return "", err
		}
	}
	return result.Value, nil
}

func storeSet(key, value string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodStore, protocol.StoreParams{
		Op:    protocol.StoreSet,
		Key:   key,
		Value: &value,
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
		return fmt.Errorf("store: %s", resp.Error.Message)
	}
	return nil
}

// toolCall sends addTool or removeTool for one optional tool.
func toolCall(method, name string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), method, map[string]string{"tool": name})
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
		return fmt.Errorf("%s: %s", method, resp.Error.Message)
	}
	return nil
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

func notifyLog(message string) error {
	note, err := protocol.NewNotification(protocol.MethodLog, protocol.LogParams{
		Level:   protocol.LevelInfo,
		Message: message,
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
	var st daemonStatus
	_ = json.Unmarshal(pdk.GetVar(varView), &st)
	errText := string(pdk.GetVar(varError))
	if errText != "" && st.State == "" {
		return map[string]any{
			"stack": []any{
				map[string]any{"status": map[string]any{"level": "error", "text": errText}},
				map[string]any{"button": map[string]any{"id": refreshID, "label": "Refresh"}},
			},
		}
	}
	switch st.State {
	case "waiting":
		return waitingView(st, errText)
	case "signedIn":
		return signedInView(st, errText)
	case "error":
		text := st.Error
		if text == "" {
			text = errText
		}
		if text == "" {
			text = "Azure CLI failed"
		}
		return map[string]any{
			"stack": []any{
				map[string]any{"status": map[string]any{"level": "error", "text": text, "fixId": refreshID}},
				toolsSection(st),
			},
		}
	default:
		return signedOutView(st, errText)
	}
}

func signedOutView(st daemonStatus, errText string) map[string]any {
	text := "Not signed in to Azure in this vault."
	if errText != "" {
		text = errText
	}
	children := []any{
		map[string]any{"status": map[string]any{"level": "warning", "text": text}},
		map[string]any{"button": map[string]any{"id": signInID, "label": "Sign in to Azure"}},
		toolsSection(st),
	}
	return map[string]any{"stack": children}
}

func waitingView(st daemonStatus, errText string) map[string]any {
	url := st.DeviceURL
	if url == "" {
		url = "https://microsoft.com/devicelogin"
	}
	code := st.DeviceCode
	if code == "" {
		code = "…"
	}
	text := "Not signed in to Azure in this vault."
	if errText != "" {
		text = errText
	}
	box := map[string]any{"url": url, "code": code}
	if st.ExpiresAt != "" {
		box["expiresAt"] = st.ExpiresAt
	}
	if st.NextCheckAt != "" {
		box["nextCheckAt"] = st.NextCheckAt
	}
	if st.Every > 0 {
		box["every"] = st.Every
	}
	// The page redraws by itself when the sign-in ends; the box counts
	// down to az's next check and to the code's expiry.
	return map[string]any{
		"stack": []any{
			map[string]any{"status": map[string]any{"level": "warning", "text": text}},
			map[string]any{"deviceCode": box},
			map[string]any{"text": map[string]any{
				"value": "Enter the code on the Microsoft page and sign in. This vault keeps the login.",
				"tone":  "muted",
			}},
			toolsSection(st),
		},
	}
}

func signedInView(st daemonStatus, errText string) map[string]any {
	statusText := "Signed in to Azure"
	level := "ready"
	if errText != "" {
		statusText = errText
		level = "warning"
	}
	// Every enabled subscription of the signed-in account is used: there
	// is nothing to pick or save.
	subRows := make([]map[string]any, 0, len(st.Subscriptions))
	for _, s := range st.Subscriptions {
		state := s.State
		if state == "" {
			state = "enabled"
		}
		// Row ids must start with a letter; a subscription id is a GUID.
		subRows = append(subRows, map[string]any{"id": "sub-" + s.ID, "cells": map[string]string{"name": s.Name, "state": state}})
	}
	vault := string(pdk.GetVar(varVault))
	if vault == "" {
		vault = "this vault"
	}
	account := st.Account
	if account == "" {
		account = "—"
	}
	tenant := st.Tenant
	if tenant == "" {
		tenant = "—"
	}
	children := []any{
		map[string]any{"status": map[string]any{"level": level, "text": statusText}},
		map[string]any{"keyValue": map[string]any{"items": []map[string]string{
			{"key": "Account", "value": account},
			{"key": "Tenant", "value": tenant},
		}}},
		map[string]any{"section": map[string]any{
			"title": "Subscriptions",
			"children": []any{
				map[string]any{"table": map[string]any{
					"id": "azure-subscriptions",
					"columns": []map[string]string{
						{"id": "name", "label": "Subscription"},
						{"id": "state", "label": "State"},
					},
					"rows":       subRows,
					"empty":      "This account has no subscriptions.",
					"select":     "none",
					"sortable":   false,
					"searchable": false,
				}},
				map[string]any{"text": map[string]any{
					"value": "Every enabled subscription of this account is used in " + vault + ". Kubernetes lists AKS clusters from them.",
					"tone":  "muted",
				}},
			},
		}},
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": signAgain, "label": "Sign in again"}},
			map[string]any{"button": map[string]any{"id": signOutID, "label": "Sign out"}},
		}},
		toolsSection(st),
	}
	return map[string]any{"stack": children}
}

func toolsSection(st daemonStatus) map[string]any {
	azVer := st.AZVersion
	if azVer == "" {
		azVer = "—"
	}
	azState := "installed"
	if st.AZVersion == "" {
		azState = "missing"
	}
	kubeVer := "—"
	kubeState := "optional"
	if st.KubeloginInstalled {
		kubeState = "installed"
		if st.KubeloginVersion != "" {
			kubeVer = st.KubeloginVersion
		}
	}
	rows := []map[string]any{
		{"id": "az", "cells": map[string]string{"tool": "az", "version": azVer, "state": azState}},
		{"id": "kubelogin", "cells": map[string]string{"tool": "kubelogin", "version": kubeVer, "state": kubeState}},
	}
	children := []any{
		map[string]any{"table": map[string]any{
			"id": "azure-tools",
			"columns": []map[string]string{
				{"id": "tool", "label": "Tool"},
				{"id": "version", "label": "Version"},
				{"id": "state", "label": "State"},
			},
			"rows":       rows,
			"select":     "none",
			"sortable":   false,
			"searchable": false,
		}},
	}
	if !st.KubeloginInstalled {
		// The button names its tool, so nobody adds it by surprise.
		why := "Optional: lets kubectl sign in to AKS clusters with your az login."
		if st.KubernetesInstalled {
			why = "Kubernetes is in this vault: AKS clusters need this"
		}
		children = append(children, map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": addKubeID, "label": "Add kubelogin"}},
			map[string]any{"text": map[string]any{"value": why, "tone": "muted"}},
		}})
	} else {
		row := []any{
			map[string]any{"button": map[string]any{"id": dropKubeID, "label": "Remove kubelogin"}},
		}
		if st.KubernetesInstalled {
			row = append(row, map[string]any{"text": map[string]any{
				"value": "Kubernetes is in this vault: AKS clusters need it to sign in.",
				"tone":  "muted",
			}})
		}
		children = append(children, map[string]any{"row": row})
	}
	return map[string]any{"section": map[string]any{
		"title":    "Tools",
		"children": children,
	}}
}

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}
