//go:build wasip1

// Command wasm is the Linode plugin.wasm. It runs sandboxed in the app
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
	varStatus  = "status"
	signInID   = "linode-signin"
	boxID      = "linode-box"
	checkID    = "linode-check"
	refreshID  = "linode-refresh"
	signOutID  = "linode-signout"
	daemonName = "cli"
	secretChan = "secret"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

type cluster struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Region  string `json:"region"`
	Version string `json:"version"`
	Status  string `json:"status"`
}

type daemonStatus struct {
	SignedIn    bool      `json:"signedIn"`
	Email       string    `json:"email"`
	Clusters    []cluster `json:"clusters"`
	ToolVersion string    `json:"toolVersion"`
	ToolState   string    `json:"toolState"`
	Error       string    `json:"error"`
	// ClustersNote says why no clusters are listed (a token without
	// Kubernetes access).
	ClustersNote string `json:"clustersNote"`
}

// start remembers the vault and asks the daemon for its status.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	if err := refreshStatus(); err != nil {
		storeError(err.Error())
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
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the Linode tab. Clicks run daemon work or askSecret.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	switch {
	case ev.Kind == protocol.UIOpen:
		if err := refreshStatus(); err != nil {
			storeError(err.Error())
		}
	case ev.Kind == protocol.UIClick && (ev.ID == signInID || ev.ID == boxID):
		if err := signIn(ev.ID == boxID); err != nil {
			storeError(err.Error())
		}
	case ev.Kind == protocol.UIClick && ev.ID == checkID:
		if err := daemonCall("status"); err != nil {
			storeError(err.Error())
		}
	case ev.Kind == protocol.UIClick && ev.ID == refreshID:
		if err := daemonCall("refresh"); err != nil {
			storeError(err.Error())
		}
	case ev.Kind == protocol.UIClick && ev.ID == signOutID:
		if err := daemonCall("signOut"); err != nil {
			storeError(err.Error())
		}
	}
	tree := view()
	if err := pdk.OutputJSON(tree); err != nil {
		return fail(err)
	}
	return 0
}

// merge is exported because the host requires it. Linode has no exports.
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
	vault := string(pdk.GetVar(varVault))
	if vault == "" {
		vault = "this vault"
	}
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "askSecret", map[string]any{
		"box":     box,
		"daemon":  daemonName,
		"channel": secretChan,
		"reason":  "Create one at cloud.linode.com → Profile → API Tokens; for Kubernetes, give it Kubernetes read access. It goes straight into " + vault + ": the Linode plugin on your Mac never sees it.",
		"label":   "API token",
		// Where tokens are made: the throwaway login box opens it.
		"url": "https://cloud.linode.com/profile/tokens",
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
	switch result.Result {
	case "opened":
		return refreshStatus()
	case "unavailable":
		return fmt.Errorf("the throwaway browser is not installed")
	case "delivered", "cancelled":
	default:
		return fmt.Errorf("askSecret result %q", result.Result)
	}
	if err := notifyLog(protocol.LevelInfo, "linode sign-in "+result.Result); err != nil {
		return err
	}
	if result.Result == "cancelled" {
		return refreshStatus()
	}
	if err := notifyAudit("signed in", map[string]string{"daemon": daemonName}); err != nil {
		return err
	}
	return refreshStatus()
}

func refreshStatus() error {
	return daemonCall("status")
}

func daemonCall(method string) error {
	id := nextID.Add(1)
	call, err := protocol.NewRequest(protocol.NumberID(id), method, nil)
	if err != nil {
		return fmt.Errorf("%s request: %w", method, err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: daemonName,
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
	var st daemonStatus
	if err := json.Unmarshal(resp.Result, &st); err != nil {
		return fmt.Errorf("daemon result: %w", err)
	}
	if st.Clusters == nil {
		st.Clusters = []cluster{}
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	pdk.SetVar(varStatus, raw)
	return nil
}

func storeError(text string) {
	st := loadStatus()
	st.Error = text
	raw, err := json.Marshal(st)
	if err != nil {
		return
	}
	pdk.SetVar(varStatus, raw)
}

func loadStatus() daemonStatus {
	raw := pdk.GetVar(varStatus)
	var st daemonStatus
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &st)
	}
	if st.Clusters == nil {
		st.Clusters = []cluster{}
	}
	return st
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

func notifyLog(level protocol.LogLevel, message string) error {
	note, err := protocol.NewNotification(protocol.MethodLog, protocol.LogParams{
		Level:   level,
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
	st := loadStatus()
	vault := string(pdk.GetVar(varVault))
	if vault == "" {
		vault = "this vault"
	}
	if st.SignedIn {
		return signedInView(st)
	}
	return signedOutView(st, vault)
}

func signedOutView(st daemonStatus, vault string) map[string]any {
	text := "Linode signs in with an API token. Create one in Linode (Profile → API Tokens), then paste it here. For Kubernetes clusters, give the token Kubernetes read access. It goes straight into " + vault + "."
	level := "warning"
	status := "Not signed in to Linode in this vault"
	if st.Error != "" {
		level = "error"
		status = st.Error
	}
	return map[string]any{"stack": []any{
		map[string]any{"status": map[string]any{"level": level, "text": status}},
		map[string]any{"text": map[string]any{"value": text}},
		map[string]any{"row": signInButtons()},
	}}
}

func signedInView(st daemonStatus) map[string]any {
	email := st.Email
	if email == "" {
		email = "Linode"
	}
	accountRows := []any{
		map[string]any{
			"id": "account",
			"cells": map[string]string{
				"account": email,
			},
		},
	}
	clusterRows := make([]any, 0, len(st.Clusters))
	for _, c := range st.Clusters {
		id := c.ID
		if id == "" {
			id = c.Label
		}
		if id == "" {
			continue
		}
		clusterRows = append(clusterRows, map[string]any{
			"id": "lke-" + id,
			"cells": map[string]string{
				"cluster": c.Label,
				"region":  c.Region,
				"version": c.Version,
			},
		})
	}
	level := "ready"
	status := "Signed in as " + email
	if st.Error != "" {
		level = "warning"
		status = st.Error
	}
	children := []any{
		map[string]any{"status": map[string]any{"level": level, "text": status}},
		map[string]any{"table": map[string]any{
			"id":         "linode-account",
			"columns":    []any{map[string]any{"id": "account", "label": "Account"}},
			"rows":       accountRows,
			"select":     "none",
			"sortable":   false,
			"searchable": false,
		}},
		map[string]any{"heading": map[string]any{"value": "Kubernetes clusters", "level": 3}},
	}
	if st.ClustersNote != "" {
		// Not a problem: a token can be made for other things. Say so
		// quietly in place of the table.
		children = append(children, map[string]any{"text": map[string]any{"value": "⚠ " + st.ClustersNote, "tone": "muted"}})
	}
	var clustersTable []any
	if st.ClustersNote == "" {
		clustersTable = append(clustersTable, map[string]any{"table": map[string]any{
			"id": "linode-clusters",
			"columns": []any{
				map[string]any{"id": "cluster", "label": "Cluster"},
				map[string]any{"id": "region", "label": "Region"},
				map[string]any{"id": "version", "label": "Version"},
			},
			"rows":       clusterRows,
			"select":     "none",
			"sortable":   true,
			"searchable": false,
			"empty":      "No LKE clusters",
		}})
	}
	children = append(children, clustersTable...)
	children = append(children,
		map[string]any{"row": []any{
			map[string]any{"button": map[string]any{"id": refreshID, "label": "Refresh"}},
			map[string]any{"button": map[string]any{"id": signOutID, "label": "Sign out"}},
		}},
	)
	children = append(children, toolsBlock(st)...)
	return map[string]any{"stack": children}
}

func toolsBlock(st daemonStatus) []any {
	ver := st.ToolVersion
	state := st.ToolState
	if state == "" {
		state = "missing"
	}
	if ver == "" {
		ver = "—"
	}
	return []any{
		map[string]any{"heading": map[string]any{"value": "Tools", "level": 3}},
		map[string]any{"table": map[string]any{
			"id": "linode-tools",
			"columns": []any{
				map[string]any{"id": "tool", "label": "Tool"},
				map[string]any{"id": "version", "label": "Version"},
				map[string]any{"id": "state", "label": "State"},
			},
			"rows": []any{
				map[string]any{
					"id": "linode-cli",
					"cells": map[string]string{
						"tool":    "linode-cli",
						"version": ver,
						"state":   state,
					},
				},
			},
			"select":     "none",
			"sortable":   false,
			"searchable": false,
		}},
		map[string]any{"text": map[string]any{"value": "Reaches only api.linode.com.", "tone": "muted"}},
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
func signInButtons() []any {
	row := []any{map[string]any{"button": map[string]any{"id": signInID, "label": "Sign in with a token…"}}}
	if loginBoxAvailable() {
		row = append(row, map[string]any{"button": map[string]any{"id": boxID, "label": "Create one in a throwaway browser"}})
	}
	return append(row, map[string]any{"button": map[string]any{"id": checkID, "label": "Check again"}})
}
