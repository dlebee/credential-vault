//go:build wasip1

// Command wasm is the Kevaso Admin plugin.wasm. It runs sandboxed in the app with
// the Extism ABI: exports start, stop, ui and merge, and calls the app through
// the host function cv.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault  = "vault"
	varStatus = "status"
	varError  = "error"
	varNote   = "note"
	varSwitch = "switch"
	varAdding = "adding" // the form is open
	varHosts  = "hosts"  // addresses to look at when the sign-in is done
	varFolder = "folder" // the cluster whose folder is being changed

	formID     = "kevaso-admin-sign-in"
	lineID     = "kevaso-admin-line"
	nameID     = "kevaso-admin-name"
	btnAdd     = "kevaso-admin-add"
	btnClose   = "kevaso-admin-close"
	btnRefresh = "kevaso-admin-refresh"
	folderID   = "kevaso-admin-folder"
	// With the cluster's name behind them:
	btnOut     = "kevaso-admin-out:"
	btnFolder  = "kevaso-admin-change:"
	formFolder = "kevaso-admin-save:"
	switchID   = "kevaso-admin-terminal:"
)

var nextID atomic.Int64

// status is the daemon's, remembered between ui calls.
type status struct {
	Clusters []cluster `json:"clusters"`
	Busy     bool      `json:"busy"`
	Error    string    `json:"error"`
}

type cluster struct {
	Name    string   `json:"name"`
	User    string   `json:"user"`
	Servers []string `json:"servers"`
	Admin   bool     `json:"admin"`
	Ended   bool     `json:"ended"`
	Error   string   `json:"error"`
	Folder  string   `json:"folder"` // the last one chosen
}

// dir is the folder kvoadm uses for the cluster: where kvoadm puts it, unless
// the person chose another.
func (c cluster) dir() string {
	if c.Folder != "" {
		return c.Folder
	}
	return "~/.kevaso/clusters/" + c.Name
}

// hookup is the app's answer about kvoadm in Terminal.
type hookup struct {
	File string            `json:"file"`
	On   map[string]string `json:"on"` // the clusters it is on for, and their folders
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
	for _, v := range []string{varVault, varStatus, varError, varNote, varSwitch, varAdding, varHosts, varFolder} {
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
	if ev.Kind != protocol.UINotify {
		pdk.SetVar(varError, nil)
		pdk.SetVar(varNote, nil)
	}
	switch ev.Kind {
	case protocol.UIOpen:
		keep(load())
	case protocol.UISubmit:
		if ev.ID == formID {
			line, _ := ev.Values[lineID].Text()
			name, _ := ev.Values[nameID].Text()
			keep(signIn(line, name))
		}
		if name, ok := strings.CutPrefix(ev.ID, formFolder); ok {
			folder, _ := ev.Values[folderID].Text()
			keep(setFolder(name, folder))
		}
	case protocol.UIClick:
		switch ev.ID {
		case btnAdd:
			pdk.SetVar(varAdding, []byte("1"))
		case btnClose:
			pdk.SetVar(varAdding, nil)
			pdk.SetVar(varFolder, nil)
		case btnRefresh:
			keep(change("refresh"))
		default:
			if name, ok := strings.CutPrefix(ev.ID, btnOut); ok {
				keep(signOut(name))
			}
			if name, ok := strings.CutPrefix(ev.ID, btnFolder); ok {
				pdk.SetVar(varFolder, []byte(name))
			}
		}
	case protocol.UIToggle:
		if name, ok := strings.CutPrefix(ev.ID, switchID); ok && ev.On != nil {
			keep(setKvoadm(name, *ev.On))
		}
	case protocol.UINotify:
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

// load reads the clusters and the switches, and closes the addresses that are
// not needed any more.
func load() error {
	raw, err := daemonCall("status", tree{})
	if err != nil {
		return err
	}
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	pdk.SetVar(varStatus, raw)
	if hosts := pdk.GetVar(varHosts); len(hosts) > 0 && !st.Busy {
		pdk.SetVar(varHosts, nil)
		if st.Error == "" {
			pdk.SetVar(varAdding, nil)
			audit("signed in")
		}
		tidy(strings.Split(string(hosts), "\n"))
	}
	return macHookup(tree{"op": "get"})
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

func named(name string) cluster {
	for _, c := range saved().Clusters {
		if c.Name == name {
			return c
		}
	}
	return cluster{Name: name}
}

// signIn reads the kvo login line, has the app ask for the addresses in it and
// then for the invite code, which goes from the app's prompt to the daemon.
// The daemon does the rest and notifies.
func signIn(line, name string) error {
	raw, err := daemonCall("prepare", tree{"line": line, "name": name})
	if err != nil {
		return err
	}
	var to struct {
		Name    string   `json:"name"`
		Servers []string `json:"servers"`
	}
	if err := json.Unmarshal(raw, &to); err != nil {
		return err
	}
	hosts := slices.Concat(to.Servers, named(to.Name).Servers) // it may have moved
	stop := func(err error) error {
		_ = change("forget")
		tidy(hosts)
		return err
	}
	if _, err := hostRequest("askHosts", tree{"hosts": to.Servers, "reason": "Sign in as an administrator to Kevaso cluster " + to.Name}); err != nil {
		return stop(err)
	}
	raw, err = hostRequest("askSecret", tree{
		"daemon":  "kvod",
		"channel": "secret",
		"reason":  "The one-time code for " + to.Name + ". It goes straight into vault " + string(pdk.GetVar(varVault)) + ": the Kevaso Admin plugin on your computer never sees it.",
		"label":   "Invite code",
	})
	if err != nil {
		return stop(err)
	}
	var got struct {
		Result string `json:"result"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		return stop(err)
	}
	if got.Result != "delivered" {
		return stop(nil)
	}
	pdk.SetVar(varHosts, []byte(strings.Join(hosts, "\n")))
	return load()
}

// tidy takes away the rules for addresses no cluster of this vault uses.
func tidy(hosts []string) {
	used := map[string]bool{}
	for _, c := range saved().Clusters {
		for _, s := range c.Servers {
			used[s] = true
		}
	}
	hosts = slices.DeleteFunc(hosts, func(h string) bool { return used[h] })
	if len(hosts) == 0 {
		return
	}
	if _, err := hostRequest("dropHosts", tree{"hosts": hosts}); err != nil {
		pdk.SetVar(varNote, []byte("The vault may still reach "+strings.Join(hosts, ", ")+": "+err.Error()))
	}
}

func signOut(name string) error {
	hosts := named(name).Servers
	raw, err := daemonCall("signOut", tree{"name": name})
	if err != nil {
		return err
	}
	audit("signed out")
	var out struct {
		Told bool `json:"told"`
	}
	err = load()
	tidy(hosts)
	if json.Unmarshal(raw, &out) == nil && !out.Told {
		pdk.SetVar(varNote, []byte("The sign-in is gone from this vault, but "+name+" could not be told. It ends there by itself; kvo users disable, as another administrator, ends it now."))
	}
	return err
}

// setFolder remembers the folder kvoadm uses for a cluster.
func setFolder(name, folder string) error {
	raw, err := daemonCall("folder", tree{"name": name, "folder": strings.TrimSpace(folder)})
	if err != nil {
		return err
	}
	pdk.SetVar(varStatus, raw)
	pdk.SetVar(varFolder, nil)
	return nil
}

// setKvoadm has the app send kvoadm to this vault for one cluster, or stop
// that. The app asks for approval and writes kvoadm's file.
func setKvoadm(name string, on bool) error {
	if !on {
		return macHookup(tree{"op": "off", "cluster": name})
	}
	return macHookup(tree{"op": "on", "cluster": name, "dir": named(name).dir()})
}

// macHookup asks the app about kvoadm in Terminal. The app itself tells the
// daemon, which serves kvoadm only for the clusters the switch is on for.
func macHookup(params tree) error {
	raw, err := hostRequest("macHookup", params)
	if err != nil {
		// What is on now can differ from what was.
		if now, err := hostRequest("macHookup", tree{"op": "get"}); err == nil {
			pdk.SetVar(varSwitch, now)
		}
		return fmt.Errorf("kvoadm in Terminal: %w", err)
	}
	pdk.SetVar(varSwitch, raw)
	return nil
}

// switchState is what the app last said.
func switchState() hookup {
	var h hookup
	_ = json.Unmarshal(pdk.GetVar(varSwitch), &h)
	return h
}

func view() tree {
	st := saved()
	hook := switchState()
	var stack []any
	for _, text := range []string{string(pdk.GetVar(varError)), st.Error} {
		if text != "" {
			stack = append(stack, line("error", text))
		}
	}
	if note := string(pdk.GetVar(varNote)); note != "" {
		stack = append(stack, line("warning", note))
	}
	if st.Busy {
		stack = append(stack, tree{"progress": tree{"value": 0, "label": "Asking the cluster…"}})
	}
	if len(st.Clusters) == 0 {
		if st.Busy {
			return tree{"stack": stack}
		}
		return tree{"stack": append(stack,
			line("warning", "Not signed in as an administrator of a Kevaso cluster in this vault."),
			signInForm(false),
		)}
	}
	for _, c := range st.Clusters {
		stack = append(stack, clusterSection(c, hook, st.Busy))
	}
	stack = append(stack, aboutSection(hook))
	if st.Busy {
		return tree{"stack": stack}
	}
	if len(pdk.GetVar(varAdding)) > 0 {
		stack = append(stack, signInForm(true))
	} else {
		stack = append(stack, tree{"row": []any{button(btnAdd, "Sign in to a cluster…"), button(btnRefresh, "Refresh")}})
	}
	return tree{"stack": stack}
}

func clusterSection(c cluster, hook hookup, busy bool) tree {
	var in []any
	switch {
	case c.Ended:
		in = append(in, line("error", "The sign-in of "+c.User+" has ended. Sign in again with a new invite code, under the same name."))
	case c.Error != "":
		in = append(in, line("error", c.Error))
	default:
		in = append(in, line("ready", "Signed in as "+c.User+", an administrator"))
	}
	if !c.Admin {
		in = append(in, line("warning", c.User+" is no longer an administrator of this cluster: the cluster will refuse most of what kvoadm asks."))
	}
	dir, on := hook.On[c.Name]
	if !on {
		dir = c.dir()
	}
	in = append(in, tree{"keyValue": tree{"items": []any{
		tree{"key": "Address", "value": strings.Join(c.Servers, ", ")},
		tree{"key": "kvoadm's folder", "value": dir},
	}}})
	hint := "Off: kvoadm cannot use this vault. On sends kvoadm through it for that folder, until the vault locks."
	if on {
		hint = "On until the vault locks. Any program you run can administer " + c.Name + " while it is on: switch it off when you are done."
	}
	in = append(in, tree{"switch": tree{
		"id":       switchID + c.Name,
		"label":    "Use this sign-in for kvoadm in Terminal",
		"value":    on,
		"hint":     hint,
		"disabled": busy,
	}})
	if busy {
		return tree{"section": tree{"title": c.Name, "children": in}}
	}
	if !on && string(pdk.GetVar(varFolder)) == c.Name {
		in = append(in, tree{"form": tree{
			"id":          formFolder + c.Name,
			"submitLabel": "Save",
			"cancel":      tree{"id": btnClose, "label": "Cancel"},
			"children": []any{
				tree{"field": tree{"id": folderID, "kind": "text", "label": "The folder with this cluster's cluster.yaml", "value": dir, "placeholder": "~/.kevaso/clusters/" + c.Name}},
			},
		}})
	}
	row := []any{button(btnOut+c.Name, "Sign out of "+c.Name)}
	if !on {
		row = append(row, button(btnFolder+c.Name, "Change folder…"))
	}
	in = append(in, tree{"row": row})
	return tree{"section": tree{"title": c.Name, "children": in}}
}

func signInForm(cancel bool) tree {
	form := tree{
		"id":          formID,
		"submitLabel": "Continue",
		"children": []any{
			text("Make an administrator for this vault, in your cluster's folder:"),
			tree{"copyLine": tree{"label": "In Terminal", "value": "kvoadm users invite vault-admin --group kevaso:cluster-admins"}},
			text("It prints two things: a kvo login line and a one-time code. Paste the line here. You approve its address, then the app asks for the code itself."),
			tree{"field": tree{"id": lineID, "kind": "text", "label": "The kvo login line", "placeholder": "kvo login https://192.0.2.10:6443 --ca sha256:…"}},
			tree{"field": tree{"id": nameID, "kind": "text", "label": "Name (optional)", "placeholder": "home"}},
			muted("Only administrators: for a plain user, use the Kevaso plugin."),
		},
	}
	if cancel {
		form["cancel"] = tree{"id": btnClose, "label": "Cancel"}
	}
	return tree{"form": form}
}

// aboutSection says what kvoadm can do through the vault, and what the person
// still has to do.
func aboutSection(hook hookup) tree {
	in := []any{
		text("While a cluster is on, kvoadm in its folder has no credential of its own: the vault adds the sign-in. It goes off each time the vault locks, and on again needs a new approval."),
		text("Works: host list, sync, drain, uncordon and addresses; users list, invite and disable; restore status; and most kvo commands, with kvoadm kvo in front."),
		text("Does not work: every command that logs in to a machine, such as system install, worker install, upgrade, backup and reset. Switch off first to run those."),
		line("warning", "kvoadm refuses to run while the folder still has a credential of its own. The app does not touch your files, so do this yourself, once:"),
		text("1. End the old certificate: kvoadm users resign HOST --name USER --revoke-older. It makes a new one, which goes with the next step."),
		text("2. In the folder's local.yaml, remove the lines certificate: and key:."),
		text("3. Delete the two files they name, admin.crt and admin.key, and any copies in backups."),
		muted("Without a certificate, kvoadm works only while the switch is on. Keep a way back in: another administrator, or SSH to a control plane."),
	}
	if hook.File != "" {
		in = append(in, muted("The app writes "+hook.File+" while a cluster is on. It holds the folder, the cluster's CA fingerprint and a socket, and nothing secret."))
	}
	return tree{"section": tree{"title": "kvoadm on this Mac", "children": in}}
}

func text(s string) tree { return tree{"text": tree{"value": s}} }

func muted(s string) tree { return tree{"text": tree{"value": s, "tone": "muted"}} }

func line(level, text string) tree { return tree{"status": tree{"level": level, "text": text}} }

func button(id, label string) tree { return tree{"button": tree{"id": id, "label": label}} }

func daemonCall(method string, params tree) (json.RawMessage, error) {
	call, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), method, params)
	if err != nil {
		return nil, err
	}
	return hostRequest(protocol.MethodDaemon, protocol.DaemonParams{Daemon: "kvod", Call: call})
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
		Event: event, Fields: map[string]string{"plugin": "kevaso-admin"}})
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
