//go:build wasip1

// Command wasm is the Kevaso plugin.wasm. It runs sandboxed in the app with
// the Extism ABI: exports start, stop, ui and merge, and calls the app through
// the host function cv.
package main

import (
	"cmp"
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
	varForm   = "form"   // the form is open, with what was typed
	varChosen = "chosen" // the cluster selected in the table
	varHosts  = "hosts"  // a sign-in is under way: addresses to look at when it is done
	varLink   = "link"   // the clusters Kevaso Admin can invite to
	varTag    = "tag"    // the end of the user name to propose

	formID     = "kevaso-sign-in"
	lineID     = "kevaso-line"
	nameID     = "kevaso-name"
	linkID     = "kevaso-link"
	clusterID  = "kevaso-link-cluster"
	userID     = "kevaso-link-user"
	roleID     = "kevaso-link-role"
	btnAdd     = "kevaso-add"
	btnClose   = "kevaso-close"
	btnInvite  = "kevaso-invite"
	btnRefresh = "kevaso-refresh"
	switchID   = "kevaso-terminal"
	tableID    = "kevaso-clusters"
	// With the cluster's name behind them:
	rowID    = "c-"
	btnOut   = "kevaso-out:"
	btnAgain = "kevaso-again:"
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
	Role    string   `json:"role"` // that Kevaso Admin invited the user with
}

// login is what is in the form for a cluster.
type login struct {
	Line    string `json:"line,omitempty"`
	Name    string `json:"name,omitempty"`
	Again   bool   `json:"again,omitempty"`  // of a sign-in that ended
	Invite  bool   `json:"invite,omitempty"` // with an invite, though Kevaso Admin could make one
	Cluster string `json:"cluster,omitempty"`
	User    string `json:"user,omitempty"`
	Role    string `json:"role,omitempty"`
}

// roleAdmin is Kevaso's own role for all of a cluster.
const roleAdmin = "cluster-admin"

// none is in the table for what is not known.
const none = "–"

// state is the cluster's, in a word or two.
func (c cluster) state() string {
	switch {
	case c.Ended:
		return "Sign in again"
	case strings.Contains(c.Error, "could not be reached"):
		return "Not reachable"
	case c.Error != "":
		return "Problem"
	}
	return "Signed in"
}

func (c cluster) role() string {
	if c.Admin {
		return "administrator"
	}
	return cmp.Or(c.Role, none)
}

// address is the first of the cluster's, and how many more there are.
func (c cluster) address() string {
	switch len(c.Servers) {
	case 0:
		return none
	case 1:
		return c.Servers[0]
	}
	return fmt.Sprintf("%s and %d more", c.Servers[0], len(c.Servers)-1)
}

// hookup is the app's answer about kvo in Terminal.
type hookup struct {
	State    string   `json:"state"` // on or off
	File     string   `json:"file"`
	Contexts []string `json:"contexts"`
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
	for _, v := range []string{varVault, varStatus, varError, varNote, varSwitch, varForm, varChosen, varHosts, varLink, varTag} {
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
			name := typedName(ev, nameID)
			l := form()
			if l.Again {
				name = l.Name
			}
			l.Line, l.Name = line, name
			setForm(&l)
			keep(signIn(line, name))
		}
		if ev.ID == linkID {
			cluster, _ := ev.Values[clusterID].Text()
			user := typedName(ev, userID)
			role, _ := ev.Values[roleID].Text()
			setForm(&login{Cluster: cluster, User: user, Role: role})
			keep(signInWithAdmin(cluster, user, role))
		}
	case protocol.UIClick:
		switch ev.ID {
		case btnAdd:
			if len(pdk.GetVar(varHosts)) == 0 {
				setForm(&login{})
			}
		case btnInvite:
			setForm(&login{Invite: true})
		case btnClose:
			setForm(nil)
		case btnRefresh:
			keep(change("refresh"))
		default:
			if name, ok := strings.CutPrefix(ev.ID, btnOut); ok {
				keep(signOut(name))
			}
			if name, ok := strings.CutPrefix(ev.ID, btnAgain); ok {
				setForm(&login{Name: name, Again: true})
			}
		}
	case protocol.UISelect:
		if ev.ID == tableID {
			name := ""
			if len(ev.Rows) > 0 {
				name = strings.TrimPrefix(ev.Rows[0], rowID)
			}
			pdk.SetVar(varChosen, []byte(name))
			setForm(nil)
		}
	case protocol.UIToggle:
		if ev.ID == switchID && ev.On != nil {
			keep(setKvo(*ev.On))
		}
	case protocol.UINotify:
		keep(load())
	}
	return answer(view())
}

// typedName is a name field's. The app leaves small letters, digits and dashes
// there; one at an end is left over from typing.
func typedName(ev protocol.UIParams, id string) string {
	v, _ := ev.Values[id].Text()
	return strings.Trim(strings.ToLower(strings.TrimSpace(v)), "-")
}

// form is what was typed into the open form.
func form() login {
	var l login
	_ = json.Unmarshal(pdk.GetVar(varForm), &l)
	return l
}

// setForm opens the form with l in it, or closes it.
func setForm(l *login) {
	if l == nil {
		pdk.SetVar(varForm, nil)
		return
	}
	raw, _ := json.Marshal(l)
	pdk.SetVar(varForm, raw)
}

// keep remembers an error for the next view.
func keep(err error) {
	if err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
}

// load reads the switch and the clusters, and brings the rest in line with
// them: the addresses the vault may reach, and kvo's contexts.
func load() error {
	// The switch first: kvo in a terminal may be waiting for it.
	hook := macHookup("get")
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
	// Without Kevaso Admin in the vault there is nothing to offer.
	link, err := hostRequest("kevasoAdmin", tree{"op": "get"})
	if err != nil {
		link = nil
	}
	pdk.SetVar(varLink, link)
	if len(pdk.GetVar(varTag)) == 0 {
		newTag()
	}
	if hosts := pdk.GetVar(varHosts); len(hosts) > 0 && !st.Busy {
		pdk.SetVar(varHosts, nil)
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
			newTag() // that name is used now
			audit("signed in")
		}
		tidy(strings.Split(string(hosts), "\n"))
	}
	if hook != nil {
		return hook
	}
	return follow()
}

// follow makes kvo's contexts those of the clusters, while the switch is on.
// With no cluster left the switch goes off.
func follow() error {
	h := switchState()
	if h.State != "on" {
		return nil
	}
	var want []string
	for _, name := range clusterNames() {
		want = append(want, string(pdk.GetVar(varVault))+"/"+name)
	}
	if len(want) == 0 {
		return macHookup("off")
	}
	slices.Sort(h.Contexts)
	slices.Sort(want)
	if slices.Equal(h.Contexts, want) {
		return nil
	}
	return macHookup("sync")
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

func clusterNames() []string {
	names := []string{}
	for _, c := range saved().Clusters {
		names = append(names, c.Name)
	}
	return names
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
	hosts := slices.Clone(to.Servers)
	for _, c := range saved().Clusters {
		if c.Name == to.Name {
			hosts = append(hosts, c.Servers...) // it may have moved
		}
	}
	stop := func(err error) error {
		_ = change("forget")
		tidy(hosts)
		return err
	}
	if _, err := hostRequest("askHosts", tree{"hosts": to.Servers, "reason": "Sign in to Kevaso cluster " + to.Name}); err != nil {
		return stop(err)
	}
	raw, err = hostRequest("askSecret", tree{
		"daemon":  "kvod",
		"channel": "secret",
		"reason":  "The one-time code your administrator sent for " + to.Name + ". It goes straight into vault " + string(pdk.GetVar(varVault)) + ": the Kevaso plugin on your computer never sees it.",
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

// signInWithAdmin has the app ask for one approval, and Kevaso Admin in this
// vault make the invite. The daemon signs in with it and notifies.
func signInWithAdmin(cluster, user, role string) error {
	raw, err := hostRequest("kevasoAdmin", tree{"op": "signIn", "cluster": cluster, "user": user, "role": role})
	if err != nil {
		return err
	}
	var to struct {
		Servers []string `json:"servers"`
	}
	if err := json.Unmarshal(raw, &to); err != nil {
		return err
	}
	pdk.SetVar(varHosts, []byte(strings.Join(to.Servers, "\n")))
	return load()
}

// linkClusters are those Kevaso Admin can invite to and this plugin is not
// signed in to.
func linkClusters() []string {
	var l struct {
		Clusters []string `json:"clusters"`
	}
	_ = json.Unmarshal(pdk.GetVar(varLink), &l)
	return slices.DeleteFunc(l.Clusters, func(name string) bool { return slices.Contains(clusterNames(), name) })
}

// newTag takes the tag the app sent with the clusters. It stays the same while
// the form is open.
func newTag() {
	var l struct {
		Tag string `json:"tag"`
	}
	_ = json.Unmarshal(pdk.GetVar(varLink), &l)
	pdk.SetVar(varTag, []byte(l.Tag))
}

// linkUser is the user name to propose: one made from the vault's name, as
// Kevaso and the app take it, and no longer than the name field keeps. Its end
// is new for each sign-in: the name of the last one is still in the cluster,
// maybe with another role.
func linkUser() string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower("vault-"+string(pdk.GetVar(varVault))))
	end := ""
	if tag := pdk.GetVar(varTag); len(tag) > 0 {
		end = "-" + string(tag)
	}
	return strings.TrimRight(name[:min(len(name), 32-len(end))], "-") + end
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
	var hosts []string
	for _, c := range saved().Clusters {
		if c.Name == name {
			hosts = c.Servers
		}
	}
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
		pdk.SetVar(varNote, []byte("The sign-in is gone from this vault, but "+name+" could not be told. It ends there by itself; an administrator can end it now."))
	}
	return err
}

// setKvo has the app give kvo this vault's clusters as contexts, or take them
// away. The app asks for approval and writes their file.
func setKvo(on bool) error {
	if on {
		return macHookup("on")
	}
	return macHookup("off")
}

// macHookup asks the app about kvo in Terminal. The app itself tells the
// daemon, which serves kvo only while the switch is on.
func macHookup(op string) error {
	params := tree{"op": op}
	if op == "on" || op == "sync" {
		params["clusters"] = clusterNames()
	}
	raw, err := hostRequest("macHookup", params)
	if err != nil {
		return fmt.Errorf("kvo in Terminal: %w", err)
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
	for _, text := range []string{string(pdk.GetVar(varError)), failed} {
		if text != "" {
			stack = append(stack, line("error", text))
		}
	}
	if note := string(pdk.GetVar(varNote)); note != "" {
		stack = append(stack, line("warning", note))
	}
	signing := len(pdk.GetVar(varHosts)) > 0
	if len(st.Clusters) == 0 {
		if signing {
			return tree{"stack": append(stack, muted("Signing in…"))}
		}
		stack = append(stack, line("warning", "Not signed in to a Kevaso cluster in this vault."))
		return tree{"stack": append(stack, signIns(false)...)}
	}
	chosen, hook := chosenOf(st.Clusters), switchState()
	row := []any{button(btnAdd, "Add a cluster…"), button(btnRefresh, "Refresh")}
	switch {
	case signing:
		row = append(row, muted("Signing in…"))
	case st.Busy:
		row = append(row, muted("Asking the clusters…"))
	}
	stack = append(stack, clusterTable(st.Clusters, chosen), tree{"row": row})
	if hook.State != "" {
		stack = append(stack, kvoSwitch(hook.State == "on"))
	}
	switch {
	case signing:
	case len(pdk.GetVar(varForm)) > 0:
		title := "Add a cluster"
		if l := form(); l.Again {
			title = "Sign in again to " + l.Name
		}
		stack = append(stack, section(title, signIns(true)...))
	case chosen == "":
		stack = append(stack, muted("Select a cluster to sign out of it."))
	default:
		for _, c := range st.Clusters {
			if c.Name == chosen {
				stack = append(stack, clusterSection(c, hook.State == "on"))
			}
		}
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

func clusterTable(list []cluster, chosen string) tree {
	rows, selected := []any{}, []string{}
	for _, c := range list {
		rows = append(rows, tree{"id": rowID + c.Name, "cells": tree{"cluster": c.Name, "address": c.address(), "user": c.User, "role": c.role(), "state": c.state()}})
		if c.Name == chosen {
			selected = []string{rowID + c.Name}
		}
	}
	return tree{"table": tree{
		"id": tableID, "columns": []any{column("cluster", "Cluster"), column("address", "Address"), column("user", "User"), column("role", "Role"), column("state", "Status")},
		"rows": rows, "select": "single", "sortable": true, "searchable": len(rows) > 10, "selected": selected}}
}

// kvoSwitch is for kvo on the computer, with all clusters of the vault.
func kvoSwitch(on bool) tree {
	hint := "Off. While it is on, any program you run can use these clusters through this vault."
	if on {
		hint = "On, for every cluster here. Any program you run can use them while the vault is open."
	}
	return tree{"switch": tree{"id": switchID, "label": "Use these sign-ins for kvo in Terminal", "value": on, "hint": hint}}
}

// clusterSection is what can be done with the selected cluster.
func clusterSection(c cluster, on bool) tree {
	var in, items, row []any
	switch {
	case c.Ended:
		row = append(row, button(btnAgain+c.Name, "Sign in again…"))
	case c.Error != "":
		in = append(in, line("error", c.Error))
	}
	switch {
	case c.Admin && c.Role == roleAdmin:
		in = append(in, muted(c.User+" is an administrator: kvo can do anything in this cluster while the vault is open."))
	case c.Admin:
		in = append(in, line("warning", c.User+" is now an administrator of this cluster, and so is kvo while this vault is open. Sign out, or ask for a plain user."))
	}
	if len(c.Servers) > 1 {
		items = append(items, tree{"key": "Addresses", "value": strings.Join(c.Servers, ", ")})
	}
	if on {
		items = append(items, tree{"key": "In Terminal", "value": "kvo ctx " + string(pdk.GetVar(varVault)) + "/" + c.Name})
	}
	if len(items) > 0 {
		in = append(in, tree{"keyValue": tree{"items": items}})
	}
	return section(c.Name, append(in, tree{"row": append(row, button(btnOut+c.Name, "Sign out"))})...)
}

// signIns is the one form for a cluster: Kevaso Admin makes the invite when it
// can, and else, or when the person wants that, the login line is pasted.
func signIns(cancel bool) []any {
	typed, names := form(), linkClusters()
	if len(names) > 0 && !typed.Invite && !typed.Again {
		return []any{linkForm(typed, names, cancel), tree{"row": []any{button(btnInvite, "Use an invite instead")}}}
	}
	name := tree{"field": tree{"id": nameID, "kind": "name", "label": "Name (optional)", "value": typed.Name, "placeholder": "home"}}
	if typed.Again {
		// The same name, so that it takes the place of the one that ended.
		name = tree{"select": tree{"id": nameID, "label": "Name", "value": typed.Name, "options": []any{tree{"value": typed.Name, "label": typed.Name}}}}
	}
	form := tree{
		"id":          formID,
		"submitLabel": "Continue",
		"children": []any{
			muted("Your administrator runs kvo users invite NAME and sends you a login line and a one-time code. The app asks for the code next."),
			tree{"field": tree{"id": lineID, "kind": "text", "label": "The kvo login line", "value": typed.Line, "placeholder": "kvo login https://192.0.2.10:6443 --ca sha256:…"}},
			name,
		},
	}
	if cancel || typed.Invite {
		form["cancel"] = tree{"id": btnClose, "label": "Cancel"}
	}
	return []any{tree{"form": form}}
}

// linkForm is for a cluster that Kevaso Admin can invite to.
func linkForm(typed login, names []string, cancel bool) tree {
	cluster := names[0]
	var clusters []any
	for _, n := range names {
		clusters = append(clusters, tree{"value": n, "label": n})
		if n == typed.Cluster {
			cluster = n
		}
	}
	form := tree{
		"id":          linkID,
		"submitLabel": "Add",
		"children": []any{
			muted("Kevaso Admin in this vault makes a user, and you approve it once."),
			tree{"select": tree{"id": clusterID, "label": "Cluster", "value": cluster, "options": clusters}},
			tree{"field": tree{"id": userID, "kind": "name", "label": "User name", "value": cmp.Or(typed.User, linkUser())}},
			tree{"select": tree{"id": roleID, "label": "Role, in every namespace", "value": cmp.Or(typed.Role, "viewer"), "options": []any{
				tree{"value": "viewer", "label": "viewer: look at what runs there"},
				tree{"value": "editor", "label": "editor: also change it, and open shells"},
				tree{"value": roleAdmin, "label": "administrator: anything in the cluster, also hosts and users"},
			}}},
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
		Event: event, Fields: map[string]string{"plugin": "kevaso"}})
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
