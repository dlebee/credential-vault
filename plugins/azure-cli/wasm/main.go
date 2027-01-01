//go:build wasip1

// Command wasm is the Azure CLI plugin.wasm. It runs sandboxed in the app
// with the Extism ABI: exports start, stop, ui, and merge, and calls the
// app through the host function cv.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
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
	azOnMacID  = "az-on-mac"
	varAZ      = "az"      // the az channel's address
	varWritten = "written" // what the exports hold, to write only changes
	varMac     = "mac"     // the "az in Terminal" switch: on, off, or unknown
	varMacFile = "macFile" // the file the switch edits
	varMacOwn  = "macOwn"  // set when each vault has its own switch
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
	pdk.SetVar(varAZ, []byte(params.Channels["az"].Address))
	pdk.SetVar(varWritten, nil)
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
	pdk.SetVar(varAZ, nil)
	pdk.SetVar(varWritten, nil)
	pdk.SetVar(varMac, nil)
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
	case protocol.UIToggle:
		if ev.ID == azOnMacID && ev.On != nil {
			op := "off"
			if *ev.On {
				op = "on"
			}
			err := macHookup(op)
			if err == nil {
				err = writeMacFiles()
			}
			if err != nil {
				pdk.SetVar(varError, []byte(err.Error()))
			}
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

// merge is exported because the host requires it. Every export of this
// plugin belongs to one vault, so there is nothing to merge.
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
	_ = macHookup("get") // the switch is hidden when this fails
	return writeMacFiles()
}

// channelAddress is what a plain TCP channel's address looks like.
var channelAddress = regexp.MustCompile(`^127\.0\.0\.1:[0-9]{1,5}$`)

// writeMacFiles writes what az on the Mac needs to go through this vault:
// the channel's address, the vault's certificate, and az's own files with a
// placeholder where the token would be. Signed out, az's files are empty.
// With the switch off every file is empty and the vault serves the Mac's az
// nothing.
func writeMacFiles() error {
	vault, addr := string(pdk.GetVar(varVault)), string(pdk.GetVar(varAZ))
	if vault == "" || !channelAddress.MatchString(addr) {
		return nil
	}
	on := string(pdk.GetVar(varMac)) == "on"
	params, err := json.Marshal(map[string]bool{"on": on})
	if err != nil {
		return err
	}
	raw, err := daemonCall("macSetup", params)
	if err != nil {
		return err
	}
	if string(pdk.GetVar(varWritten)) == addr+string(raw) {
		return nil
	}
	var files struct {
		Profile string `json:"profile"`
		Cache   string `json:"cache"`
		CA      string `json:"ca"`
	}
	if err := json.Unmarshal(raw, &files); err != nil {
		return fmt.Errorf("az on this Mac: %w", err)
	}
	proxy := ""
	if on {
		proxy = "http://" + addr + "\n"
	}
	// proxy goes last: it is what says the others are there.
	for _, f := range [][2]string{
		{"ca.pem", files.CA},
		{"azureProfile.json", files.Profile},
		{"msal_token_cache.json", files.Cache},
		{"proxy", proxy},
	} {
		if err := exportFile("az/"+vault+"/"+f[0], []byte(f[1])); err != nil {
			return fmt.Errorf("az on this Mac: %w", err)
		}
	}
	pdk.SetVar(varWritten, []byte(addr+string(raw)))
	return nil
}

// exportFile asks the host to write one exported file.
func exportFile(name string, body []byte) error {
	_, err := hostRequest(protocol.MethodExport, protocol.ExportParams{
		Name:          name,
		ContentBase64: base64.StdEncoding.EncodeToString(body),
	})
	return err
}

// macHookup asks the app to read, turn on or turn off "az in Terminal".
// Only the app edits the person's shell file.
func macHookup(op string) error {
	raw, err := hostRequest("macHookup", map[string]string{"op": op})
	if err != nil {
		if op == "get" {
			pdk.SetVar(varMac, nil)
		}
		return fmt.Errorf("az in Terminal: %w", err)
	}
	var st struct {
		State    string `json:"state"`
		File     string `json:"file"`
		PerVault bool   `json:"perVault"` // not from an app before 0.19
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return err
	}
	pdk.SetVar(varMacOwn, nil)
	if st.PerVault {
		pdk.SetVar(varMacOwn, []byte("1"))
	}
	pdk.SetVar(varMac, []byte(st.State))
	pdk.SetVar(varMacFile, []byte(st.File))
	return nil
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
		return nil, fmt.Errorf("%s", resp.Error.Message)
	}
	return resp.Result, nil
}

// macSection is the switch for az on the Mac. Each vault has its own. An
// earlier app has one for the whole Mac, shown in every vault with this plugin.
func macSection() []any {
	state := string(pdk.GetVar(varMac))
	if state == "" || len(pdk.GetVar(varAZ)) == 0 {
		return nil
	}
	vault := string(pdk.GetVar(varVault))
	hint := "Off: az in Terminal uses your own az login. On adds one line to " + string(pdk.GetVar(varMacFile)) + ", for new Terminal windows."
	if state == "on" {
		hint = "For the whole Mac. While " + vault + " is the one open vault with Azure CLI, az uses its sign-in; with none open, your own az login. The token stays in the vault. With two open, name one: CV_VAULT=" + vault + " az …"
		if len(pdk.GetVar(varMacOwn)) > 0 {
			hint = "While " + vault + " is open, az uses its sign-in; with no such vault open, your own az login. The token stays in the vault. With several open, the top one in All vaults is used. To name one: CV_VAULT=" + vault + " az …"
		}
	}
	return []any{map[string]any{"section": map[string]any{
		"title": "On this Mac",
		"children": []any{map[string]any{"switch": map[string]any{
			"id":    azOnMacID,
			"label": "Use this sign-in for az in Terminal",
			"value": state == "on",
			"hint":  hint,
		}}},
	}}}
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

// view is the state's page with the Mac's switch at the end.
func view() map[string]any {
	tree := stateView()
	if stack, ok := tree["stack"].([]any); ok {
		tree["stack"] = append(stack, macSection()...)
	}
	return tree
}

func stateView() map[string]any {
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
