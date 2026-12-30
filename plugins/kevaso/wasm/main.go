//go:build wasip1

// Command wasm is the Kevaso plugin.wasm. It runs sandboxed in the app with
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
	varLink   = "link"   // the clusters Kevaso Admin can invite to

	formID     = "kevaso-sign-in"
	lineID     = "kevaso-line"
	nameID     = "kevaso-name"
	linkID     = "kevaso-link"
	clusterID  = "kevaso-link-cluster"
	userID     = "kevaso-link-user"
	roleID     = "kevaso-link-role"
	btnAdd     = "kevaso-add"
	btnClose   = "kevaso-close"
	btnRefresh = "kevaso-refresh"
	btnOut     = "kevaso-out:" // and the cluster's name
	switchID   = "kevaso-terminal"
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
	for _, v := range []string{varVault, varStatus, varError, varNote, varSwitch, varAdding, varHosts, varLink} {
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
		if ev.ID == linkID {
			cluster, _ := ev.Values[clusterID].Text()
			if names := linkClusters(); cluster == "" && len(names) == 1 {
				cluster = names[0] // the form has no menu for one
			}
			user, _ := ev.Values[userID].Text()
			role, _ := ev.Values[roleID].Text()
			keep(signInWithAdmin(cluster, strings.TrimSpace(user), role))
		}
	case protocol.UIClick:
		switch ev.ID {
		case btnAdd:
			pdk.SetVar(varAdding, []byte("1"))
		case btnClose:
			pdk.SetVar(varAdding, nil)
		case btnRefresh:
			keep(change("refresh"))
		default:
			if name, ok := strings.CutPrefix(ev.ID, btnOut); ok {
				keep(signOut(name))
			}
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
	pdk.SetVar(varStatus, raw)
	// Without Kevaso Admin in the vault there is nothing to offer.
	link, err := hostRequest("kevasoAdmin", tree{"op": "get"})
	if err != nil {
		link = nil
	}
	pdk.SetVar(varLink, link)
	if hosts := pdk.GetVar(varHosts); len(hosts) > 0 && !st.Busy {
		pdk.SetVar(varHosts, nil)
		if st.Error == "" {
			pdk.SetVar(varAdding, nil)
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

// linkUser is the user name to propose: one made from the vault's name, as
// Kevaso and the app take it.
func linkUser() string {
	name := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower("vault-"+string(pdk.GetVar(varVault))))
	return strings.TrimRight(name[:min(len(name), 40)], "-")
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
	vault := string(pdk.GetVar(varVault))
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
		stack = append(stack, line("warning", "Not signed in to a Kevaso cluster in this vault."))
		return tree{"stack": append(append(stack, linkForm()...), signInForm(false))}
	}
	for _, c := range st.Clusters {
		stack = append(stack, clusterSection(c, st.Busy))
	}
	stack = append(stack, kvoSection(vault)...)
	if st.Busy {
		return tree{"stack": stack}
	}
	if len(pdk.GetVar(varAdding)) > 0 {
		stack = append(append(stack, linkForm()...), signInForm(true))
	} else {
		stack = append(stack, tree{"row": []any{button(btnAdd, "Sign in to a cluster…"), button(btnRefresh, "Refresh")}})
	}
	return tree{"stack": stack}
}

func clusterSection(c cluster, busy bool) tree {
	var in []any
	switch {
	case c.Ended:
		in = append(in, line("error", "The sign-in of "+c.User+" has ended. Sign in again with a new invite code, under the same name."))
	case c.Error != "":
		in = append(in, line("error", c.Error))
	default:
		in = append(in, line("ready", "Signed in as "+c.User))
	}
	if c.Admin {
		in = append(in, line("warning", c.User+" is now an administrator of this cluster. kvo has that power too while this vault is open. Sign out, or ask for a plain user."))
	}
	in = append(in, tree{"keyValue": tree{"items": []any{
		tree{"key": "Address", "value": strings.Join(c.Servers, ", ")},
	}}})
	if !busy {
		in = append(in, tree{"row": []any{button(btnOut+c.Name, "Sign out of "+c.Name)}})
	}
	return tree{"section": tree{"title": c.Name, "children": in}}
}

func signInForm(cancel bool) tree {
	form := tree{
		"id":          formID,
		"submitLabel": "Continue",
		"children": []any{
			tree{"text": tree{"value": "Your administrator makes an invite with kvo users invite NAME and sends you two things: a kvo login line and a one-time code. Paste the line here. You approve its address, then the app asks for the code itself."}},
			tree{"field": tree{"id": lineID, "kind": "text", "label": "The kvo login line", "placeholder": "kvo login https://192.0.2.10:6443 --ca sha256:…"}},
			tree{"field": tree{"id": nameID, "kind": "text", "label": "Name (optional)", "placeholder": "home"}},
			tree{"text": tree{"value": "Only plain users: an administrator's invite is not taken.", "tone": "muted"}},
		},
	}
	if cancel {
		form["cancel"] = tree{"id": btnClose, "label": "Cancel"}
	}
	if len(linkClusters()) > 0 {
		return tree{"section": tree{"title": "Or with a kvo login line", "children": []any{tree{"form": form}}}}
	}
	return tree{"form": form}
}

// linkForm offers "Sign in with Kevaso Admin", when it can invite.
func linkForm() []any {
	names := linkClusters()
	if len(names) == 0 {
		return nil
	}
	in := []any{tree{"text": tree{"value": "Kevaso Admin in this vault invites a plain user, and this plugin signs in as them. You approve it once."}}}
	label := "Sign in to " + names[0]
	if len(names) > 1 {
		label = "Sign in with Kevaso Admin"
		var clusters []any
		for _, n := range names {
			clusters = append(clusters, tree{"value": n, "label": n})
		}
		in = append(in, tree{"select": tree{"id": clusterID, "label": "Cluster", "value": names[0], "options": clusters}})
	}
	in = append(in,
		tree{"field": tree{"id": userID, "kind": "text", "label": "User name", "value": linkUser()}},
		tree{"select": tree{"id": roleID, "label": "Role, in every namespace", "value": "viewer", "options": []any{
			tree{"value": "viewer", "label": "viewer: look at what runs there"},
			tree{"value": "editor", "label": "editor: also change it, and open shells"},
		}}})
	return []any{tree{"section": tree{"title": "Sign in with Kevaso Admin", "children": []any{tree{"form": tree{
		"id":          linkID,
		"submitLabel": label,
		"children":    in,
	}}}}}}
}

// kvoSection is the switch for kvo on the computer.
func kvoSection(vault string) []any {
	h := switchState()
	if h.State == "" {
		return nil
	}
	hint := "Off: kvo cannot use this vault. On adds its clusters as kvo contexts, in " + h.File + ". The sign-in stays in the vault."
	if h.State == "on" {
		hint = "In Terminal, choose one with kvo ctx: " + strings.Join(h.Contexts, ", ") + ". While " + vault + " is locked, kvo says so. Clusters you sign in to later are added too."
	}
	return []any{tree{"section": tree{
		"title": "On this Mac",
		"children": []any{tree{"switch": tree{
			"id":    switchID,
			"label": "Use these sign-ins for kvo in Terminal",
			"value": h.State == "on",
			"hint":  hint,
		}}},
	}}}
}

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
