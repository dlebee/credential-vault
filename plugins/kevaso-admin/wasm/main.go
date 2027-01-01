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
	varUndone = "undone" // the app's error, until the person does something
	varNote   = "note"
	varSwitch = "switch"
	varForm   = "form"   // what is in the open sign-in form
	varChosen = "chosen" // the cluster selected in the table
	varBegun  = "begun"  // a sign-in is under way
	varKeys   = "keys"   // the SSH plugin's, as the app lists them
	varFolder = "folder" // the cluster whose folder is being changed

	formID     = "kevaso-admin-ssh"
	addressID  = "kevaso-admin-ssh-address"
	keyID      = "kevaso-admin-ssh-key"
	nameID     = "kevaso-admin-ssh-name"
	tableID    = "kevaso-admin-clusters"
	btnAdd     = "kevaso-admin-add"
	btnClose   = "kevaso-admin-close"
	btnRefresh = "kevaso-admin-refresh"
	folderID   = "kevaso-admin-folder"
	// With the cluster's name behind them:
	rowID      = "c-"
	btnOut     = "kevaso-admin-out:"
	btnAgain   = "kevaso-admin-again:"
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
	Left     string    `json:"left"`
}

type cluster struct {
	Name    string   `json:"name"`
	User    string   `json:"user"`
	Servers []string `json:"servers"`
	Admin   bool     `json:"admin"`
	Ended   bool     `json:"ended"`
	Error   string   `json:"error"`
	Folder  string   `json:"folder"` // the last one chosen
	// Machine is the control plane it signed in through: host:port, and since
	// a later version who logged in and the key's fingerprint.
	Machine struct {
		Address string `json:"address"`
		User    string `json:"user"`
		Key     string `json:"key"`
	} `json:"machine"`
}

// login is what the sign-in form has in it.
type login struct {
	Address string `json:"address"`
	Key     string `json:"key"`
	Name    string `json:"name"`
	Again   bool   `json:"again"` // for a cluster whose sign-in ended
}

// controlPlane is what the person gives for it: [user@]host[:port].
func (c cluster) controlPlane() string {
	at := strings.TrimSuffix(c.Machine.Address, ":22")
	if at != "" && c.Machine.User != "" {
		at = c.Machine.User + "@" + at
	}
	return at
}

// sshKey is the key's name in the SSH plugin now. listed says whether the app
// could list the keys there.
func (c cluster) sshKey(keys []sshKey, listed bool) string {
	if c.Machine.Key == "" {
		return none
	}
	for _, k := range keys {
		if k.Fingerprint == c.Machine.Key {
			return k.Name
		}
	}
	if listed {
		return "removed from SSH"
	}
	return c.Machine.Key[:min(len(c.Machine.Key), 15)] + "…"
}

func (c cluster) state() string {
	switch {
	case c.Ended:
		return "Sign in again"
	case strings.Contains(c.Error, "could not be reached"):
		return "Not reachable"
	case c.Error != "":
		return "Problem"
	case !c.Admin:
		return "Not an administrator"
	}
	return "Signed in"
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

// none is in the table for what is not known.
const none = "–"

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
	for _, v := range []string{varVault, varStatus, varError, varUndone, varNote, varSwitch, varForm, varChosen, varBegun, varKeys, varFolder} {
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
	if ev.Kind != protocol.UINotify && ev.Kind != protocol.UIOpen {
		pdk.SetVar(varUndone, nil)
	}
	switch ev.Kind {
	case protocol.UIOpen:
		keep(load())
	case protocol.UISubmit:
		if ev.ID == formID {
			address, _ := ev.Values[addressID].Text()
			key, _ := ev.Values[keyID].Text()
			// The app's name field leaves small letters, digits and dashes;
			// one at an end is left over from typing.
			name, _ := ev.Values[nameID].Text()
			name = strings.Trim(strings.ToLower(strings.TrimSpace(name)), "-")
			l := form()
			if l.Again {
				name = l.Name
			}
			setForm(&login{address, key, name, l.Again})
			keep(signIn(address, key, name))
		}
		if name, ok := strings.CutPrefix(ev.ID, formFolder); ok {
			folder, _ := ev.Values[folderID].Text()
			keep(setFolder(name, folder))
		}
	case protocol.UIClick:
		switch ev.ID {
		case btnAdd:
			if len(pdk.GetVar(varBegun)) == 0 {
				setForm(&login{})
			}
		case btnClose:
			setForm(nil)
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
			if name, ok := strings.CutPrefix(ev.ID, btnAgain); ok {
				c := named(name)
				keys, _ := sshKeys()
				setForm(&login{c.controlPlane(), c.sshKey(keys, true), c.Name, true})
			}
		}
	case protocol.UISelect:
		if ev.ID == tableID {
			name := ""
			if len(ev.Rows) > 0 {
				name = strings.TrimPrefix(ev.Rows[0], rowID)
			}
			pdk.SetVar(varChosen, []byte(name))
			pdk.SetVar(varFolder, nil)
			setForm(nil)
		}
	case protocol.UIToggle:
		if name, ok := strings.CutPrefix(ev.ID, switchID); ok && ev.On != nil {
			keep(setKvoadm(name, *ev.On))
		}
	case protocol.UINotify:
		keep(load())
		// The app could not end a sign-in that it had to.
		var p struct {
			Undone string `json:"undone"`
		}
		if ev.Name == "signInDone" && json.Unmarshal(ev.Params, &p) == nil && p.Undone != "" {
			pdk.SetVar(varUndone, []byte(p.Undone))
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

// load reads the clusters, the switches and the SSH plugin's keys.
func load() error {
	raw, err := daemonCall("status", tree{})
	if err != nil {
		return err
	}
	var st status
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("status: %w", err)
	}
	before := saved().Clusters
	pdk.SetVar(varStatus, raw)
	if len(pdk.GetVar(varBegun)) > 0 && !st.Busy {
		pdk.SetVar(varBegun, nil)
		if st.Error == "" {
			// The cluster that is new, or was signed in to again, is selected.
			name := form().Name
			for _, c := range st.Clusters {
				if !slices.ContainsFunc(before, func(b cluster) bool { return b.Name == c.Name }) {
					name = c.Name
				}
			}
			if name != "" {
				pdk.SetVar(varChosen, []byte(name))
			}
			setForm(nil)
		}
	}
	// Without the SSH plugin in the vault there are none.
	keys, err := hostRequest("kevasoSSH", tree{"op": "get"})
	if err != nil {
		keys = nil
	}
	pdk.SetVar(varKeys, keys)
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

// form is what the open sign-in form has in it.
func form() login {
	var l login
	_ = json.Unmarshal(pdk.GetVar(varForm), &l)
	return l
}

// setForm opens the sign-in form with l in it, or closes it.
func setForm(l *login) {
	if l == nil {
		pdk.SetVar(varForm, nil)
		return
	}
	raw, _ := json.Marshal(l)
	pdk.SetVar(varForm, raw)
}

func named(name string) cluster {
	for _, c := range saved().Clusters {
		if c.Name == name {
			return c
		}
	}
	return cluster{Name: name}
}

// signIn has the app look at the machine, ask for one approval, and have the
// SSH plugin sign the login. The daemon does the rest and notifies.
func signIn(address, key, name string) error {
	if _, err := hostRequest("kevasoSSH", tree{"op": "signIn", "address": address, "key": key, "name": name}); err != nil {
		return err
	}
	pdk.SetVar(varBegun, []byte("1"))
	return load()
}

// sshKey is a key of the SSH plugin.
type sshKey struct {
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
}

// sshKeys are those there are. listed is false when the app could not say.
func sshKeys() (keys []sshKey, listed bool) {
	var l struct {
		Keys []sshKey `json:"keys"`
	}
	err := json.Unmarshal(pdk.GetVar(varKeys), &l)
	return l.Keys, err == nil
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
	var stack []any
	failed := st.Error
	if st.Busy {
		failed = "" // that was the time before
	}
	for _, text := range []string{string(pdk.GetVar(varError)), string(pdk.GetVar(varUndone)), failed} {
		if text != "" {
			stack = append(stack, line("error", text))
		}
	}
	if note := string(pdk.GetVar(varNote)); note != "" {
		stack = append(stack, line("warning", note))
	}
	if st.Left != "" && !st.Busy {
		stack = append(stack, line("warning", st.Left))
	}
	signing := len(pdk.GetVar(varBegun)) > 0
	if len(st.Clusters) == 0 {
		if signing {
			return tree{"stack": append(stack, muted("Signing in…"))}
		}
		if keys, _ := sshKeys(); len(keys) > 0 {
			stack = append(stack, line("warning", "Not signed in as an administrator of a Kevaso cluster in this vault."))
		}
		return tree{"stack": append(stack, signIns(false))}
	}
	chosen, hook := chosenOf(st.Clusters), switchState()
	row := []any{button(btnAdd, "Add a cluster…"), button(btnRefresh, "Refresh")}
	switch {
	case signing:
		row = append(row, muted("Signing in…"))
	case st.Busy:
		row = append(row, muted("Asking the clusters…"))
	}
	stack = append(stack, clusterTable(st.Clusters, chosen, hook), tree{"row": row})
	switch {
	case signing:
	case len(pdk.GetVar(varForm)) > 0:
		title := "Add a cluster"
		if l := form(); l.Again {
			title = "Sign in again to " + l.Name
		}
		stack = append(stack, section(title, signIns(true)))
	case chosen == "":
		stack = append(stack, muted("Select a cluster to use it with kvoadm or to sign out."))
	default:
		stack = append(stack, clusterSection(named(chosen), hook))
	}
	return tree{"stack": stack}
}

// chosenOf is the cluster selected in the table: the only one there is, or the
// one the person chose.
func chosenOf(list []cluster) string {
	if len(list) == 1 {
		return list[0].Name
	}
	chosen := string(pdk.GetVar(varChosen))
	if slices.ContainsFunc(list, func(c cluster) bool { return c.Name == chosen }) {
		return chosen
	}
	return ""
}

func clusterTable(list []cluster, chosen string, hook hookup) tree {
	keys, listed := sshKeys()
	rows, selected := []any{}, []string{}
	for _, c := range list {
		at, kvoadm := c.controlPlane(), "Off"
		if at == "" {
			at = none
		}
		if _, on := hook.On[c.Name]; on {
			kvoadm = "On"
		}
		rows = append(rows, tree{"id": rowID + c.Name, "cells": tree{"cluster": c.Name, "machine": at, "key": c.sshKey(keys, listed), "state": c.state(), "kvoadm": kvoadm}})
		if c.Name == chosen {
			selected = []string{rowID + c.Name}
		}
	}
	return tree{"table": tree{
		"id": tableID, "columns": []any{column("cluster", "Cluster"), column("machine", "Control plane"), column("key", "SSH key"), column("state", "Status"), column("kvoadm", "kvoadm")},
		"rows": rows, "select": "single", "sortable": true, "searchable": len(rows) > 10, "selected": selected}}
}

// clusterSection is what can be done with the selected cluster.
func clusterSection(c cluster, hook hookup) tree {
	var in []any
	switch {
	case c.Ended:
	case c.Error != "":
		in = append(in, line("error", c.Error))
	case !c.Admin:
		in = append(in, line("warning", c.User+" is no longer an administrator of this cluster: the cluster will refuse most of what kvoadm asks."))
	}
	dir, on := hook.On[c.Name]
	if !on {
		dir = c.dir()
	}
	editing := !on && string(pdk.GetVar(varFolder)) == c.Name
	var row []any
	if c.Ended {
		row = append(row, button(btnAgain+c.Name, "Sign in again…"))
	}
	if on || !c.Ended {
		hint := "Off. While it is on, any program you run can administer " + c.Name + " through this vault."
		if on {
			hint = "On until the vault locks. Any program you run can administer " + c.Name + " meanwhile: switch it off when you are done."
		}
		in = append(in, tree{"switch": tree{"id": switchID + c.Name, "label": "Use this sign-in for kvoadm in Terminal", "value": on, "hint": hint}})
		if !on && c.Folder != "" {
			in = append(in, muted("Before you switch it on, take the certificate out of local.yaml in kvoadm's folder (the README has the steps), and keep another way in."))
		}
		if editing {
			in = append(in, tree{"form": tree{
				"id":          formFolder + c.Name,
				"submitLabel": "Save",
				"cancel":      tree{"id": btnClose, "label": "Cancel"},
				"children": []any{
					tree{"field": tree{"id": folderID, "kind": "text", "label": "The folder with this cluster's cluster.yaml", "value": dir, "placeholder": "~/.kevaso/clusters/" + c.Name}},
				},
			}})
		}
		if !on && !editing {
			row = append(row, button(btnFolder+c.Name, "Change folder…"))
		}
	}
	var items []any
	if (on || !c.Ended) && !editing {
		items = append(items, tree{"key": "kvoadm's folder", "value": dir})
	}
	items = append(items, tree{"key": "Cluster user", "value": c.User})
	in = append(in, tree{"keyValue": tree{"items": items}}, tree{"row": append(row, button(btnOut+c.Name, "Sign out"))})
	return section(c.Name, in...)
}

// signIns is the way in, or what is missing for it.
func signIns(cancel bool) tree {
	keys, _ := sshKeys()
	if len(keys) == 0 {
		in := []any{line("warning", "Add the SSH plugin and your key to this vault first: Kevaso Admin signs in over SSH.")}
		if cancel {
			in = append(in, tree{"row": []any{button(btnClose, "Cancel")}})
		}
		return tree{"stack": in}
	}
	typed, key := form(), keys[0].Name
	var options []any
	for _, k := range keys {
		options = append(options, tree{"value": k.Name, "label": k.Name + " (" + k.Fingerprint + ")"})
		if k.Name == typed.Key {
			key = k.Name
		}
	}
	name := tree{"field": tree{"id": nameID, "kind": "name", "label": "Name (optional)", "value": typed.Name, "placeholder": "the cluster's own"}}
	if typed.Again {
		// The same name, so that it takes the place of the one that ended.
		name = tree{"select": tree{"id": nameID, "label": "Name", "value": typed.Name, "options": []any{tree{"value": typed.Name, "label": typed.Name}}}}
	}
	form := tree{
		"id":          formID,
		"submitLabel": "Sign in over SSH",
		"children": []any{
			muted("Log in as root, or as a user with sudo without a password. The approval shows the server's key: compare it."),
			tree{"field": tree{"id": addressID, "kind": "text", "label": "Control plane", "value": typed.Address, "placeholder": "ubuntu@192.0.2.10"}},
			tree{"select": tree{"id": keyID, "label": "SSH key", "value": key, "options": options}},
			name,
		},
	}
	if cancel {
		form["cancel"] = tree{"id": btnClose, "label": "Cancel"}
	}
	return tree{"form": form}
}

func section(title string, in ...any) tree {
	return tree{"section": tree{"title": title, "children": in}}
}

func column(id, label string) tree { return tree{"id": id, "label": label} }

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
