//go:build wasip1

// Command wasm is the SSH plugin.wasm. It runs sandboxed in the app with the
// Extism ABI: exports start, stop, ui and merge, and calls the app through the
// host function cv.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault  = "vault"
	varStatus = "status"
	varError  = "error"
	varSwitch = "switch"
	varOpen   = "open" // the form that is open
	varKey    = "key"  // the chosen key
	varHost   = "host" // the chosen server

	formBring = "ssh-bring"
	formMake  = "ssh-make"
	formHost  = "ssh-add-host"
	formGone  = "ssh-remove-key" // the question, not a form
	btnBring  = "ssh-bring-open"
	btnMake   = "ssh-make-open"
	btnHost   = "ssh-host-open"
	btnGone   = "ssh-remove-open"
	btnDelete = "ssh-remove-now"
	btnDrop   = "ssh-host-drop"
	btnClose  = "ssh-close"
	keyTable  = "ssh-keys"
	hostTable = "ssh-hosts"
	switchID  = "ssh-terminal"

	passphraseTries = 3
)

var nextID atomic.Int64

// status is the daemon's, remembered between ui calls.
type status struct {
	Keys  []key  `json:"keys"`
	Hosts []host `json:"hosts"`
}

type key struct {
	Name        string `json:"name"`
	Kind        string `json:"kind"`
	Made        bool   `json:"made"`
	Public      string `json:"public"`
	Fingerprint string `json:"fingerprint"`
}

type host struct {
	Host string `json:"host"`
	Key  string `json:"key"`
}

// hookup is the app's answer about ssh on the computer.
type hookup struct {
	State string `json:"state"` // on or off
	File  string `json:"file"`
	Agent string `json:"agent"`
	SSH   string `json:"ssh"` // Windows' own, when it is there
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
	for _, v := range []string{varVault, varStatus, varError, varSwitch, varOpen, varKey, varHost} {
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
	if ev.Kind == protocol.UINotify {
		used(ev)
		return answer(view())
	}
	pdk.SetVar(varError, nil)
	keep(handle(ev))
	return answer(view())
}

func handle(ev protocol.UIParams) error {
	switch ev.Kind {
	case protocol.UIOpen:
		return load()
	case protocol.UISelect:
		choose(ev.ID, ev.Rows)
	case protocol.UIToggle:
		if ev.ID == switchID && ev.On != nil {
			if *ev.On {
				return macHookup("on")
			}
			return macHookup("off")
		}
	case protocol.UISubmit:
		text := func(id string) string { v, _ := ev.Values[id].Text(); return strings.TrimSpace(v) }
		// The app's name field leaves small letters, digits and dashes; one
		// at an end is left over from typing.
		keyName := func(id string) string { return strings.Trim(strings.ToLower(text(id)), "-") }
		var err error
		switch ev.ID {
		case formBring:
			err = bring(keyName("ssh-bring-name"))
		case formMake:
			name := keyName("ssh-make-name")
			err = change("makeKey", tree{"name": name})
			if err == nil {
				pdk.SetVar(varKey, []byte(name))
				audit("key made", map[string]string{"key": name})
			}
		case formHost:
			err = addHost(text("ssh-host-name"), text("ssh-host-key"))
		default:
			return nil
		}
		if err == nil {
			pdk.SetVar(varOpen, nil)
		}
		return err
	case protocol.UIClick:
		switch ev.ID {
		case btnBring, btnMake, btnHost, btnGone:
			pdk.SetVar(varOpen, []byte(map[string]string{btnBring: formBring, btnMake: formMake, btnHost: formHost, btnGone: formGone}[ev.ID]))
		case btnClose:
			pdk.SetVar(varOpen, nil)
		case btnDrop:
			name := string(pdk.GetVar(varHost))
			pdk.SetVar(varHost, nil)
			if err := change("removeHost", tree{"host": name}); err != nil {
				return err
			}
			return macHookup("sync")
		case btnDelete:
			name := string(pdk.GetVar(varKey))
			pdk.SetVar(varOpen, nil)
			if err := change("removeKey", tree{"name": name}); err != nil {
				return err
			}
			pdk.SetVar(varKey, nil)
			audit("key removed", map[string]string{"key": name})
			return macHookup("sync")
		}
	}
	return nil
}

// used puts what the daemon signed, or refused, in the activity log.
func used(ev protocol.UIParams) {
	if ev.Name != "used" {
		return
	}
	var u struct{ Event, Key, User, Host, Why string }
	if json.Unmarshal(ev.Params, &u) != nil || (u.Event != "login" && u.Event != "refused") {
		return
	}
	fields := map[string]string{}
	for k, v := range map[string]string{"key": u.Key, "user": u.User, "server": u.Host, "why": u.Why} {
		if v != "" {
			fields[k] = v
		}
	}
	audit("ssh "+u.Event, fields)
}

// keep remembers an error for the next view.
func keep(err error) {
	if err != nil {
		pdk.SetVar(varError, []byte(err.Error()))
	}
}

// load reads the keys and brings ssh on the computer in line with them.
func load() error {
	if err := change("status", tree{}); err != nil {
		return err
	}
	return macHookup("sync")
}

// change calls a daemon method that answers with the new status.
func change(method string, params tree) error {
	raw, err := daemonCall(method, params)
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

func rowKey(name string) string { return "k-" + name }
func rowHost(i int) string      { return "h-" + strconv.Itoa(i) }

func choose(table string, rows []string) {
	st := saved()
	pick := func(id string) bool { return len(rows) > 0 && rows[0] == id }
	switch table {
	case keyTable:
		pdk.SetVar(varKey, nil)
		pdk.SetVar(varOpen, nil)
		for _, k := range st.Keys {
			if pick(rowKey(k.Name)) {
				pdk.SetVar(varKey, []byte(k.Name))
			}
		}
	case hostTable:
		pdk.SetVar(varHost, nil)
		for i, h := range st.Hosts {
			if pick(rowHost(i)) {
				pdk.SetVar(varHost, []byte(h.Host))
			}
		}
	}
}

// bring has the app's own prompt take a private key, and its passphrase when
// it has one, and hand them to the daemon. This program never sees either.
func bring(name string) error {
	if err := change("prepare", tree{"name": name}); err != nil {
		return err
	}
	stop := func(err error) error {
		_, _ = daemonCall("forget", tree{})
		return err
	}
	vault := string(pdk.GetVar(varVault))
	ask, label := "Paste the private key "+name+": the whole file, from the BEGIN line to the END line. It goes straight into vault "+vault+": the SSH plugin on your computer never sees it.", "Private key"
	want := "ssh-private-key" // a password manager offers its SSH keys first
	for range 1 + passphraseTries {
		raw, err := hostRequest("askSecret", tree{"daemon": "agent", "channel": "secret", "reason": ask, "label": label, "want": want})
		if err != nil {
			return stop(err)
		}
		var got struct {
			Result string `json:"result"`
		}
		if err := json.Unmarshal(raw, &got); err != nil || got.Result != "delivered" {
			return stop(err)
		}
		if raw, err = daemonCall("brought", tree{}); err != nil {
			return stop(err)
		}
		var is struct {
			Need string `json:"need"`
		}
		if err := json.Unmarshal(raw, &is); err != nil {
			return stop(err)
		}
		switch is.Need {
		case "":
			audit("key brought in", map[string]string{"key": name})
			pdk.SetVar(varKey, []byte(name))
			return change("status", tree{})
		case "again":
			ask = "That was not the passphrase of " + name + ". Try again."
		default:
			ask = "The key " + name + " has a passphrase. It is needed once, to read the key: the vault protects it from now on."
		}
		label, want = "Passphrase", ""
	}
	return stop(errors.New("that passphrase does not open the key"))
}

// addHost gives a server a key. When the app cannot take it, the vault does
// not keep it either.
func addHost(name, key string) error {
	was := map[string]bool{}
	for _, h := range saved().Hosts {
		was[h.Host] = true
	}
	if err := change("addHost", tree{"host": name, "key": key}); err != nil {
		return err
	}
	err := macHookup("sync")
	if err != nil {
		for _, h := range saved().Hosts {
			if !was[h.Host] {
				_ = change("removeHost", tree{"host": h.Host})
			}
		}
	}
	return err
}

// macHookup asks the app about ssh on the computer. The app writes ssh's
// settings and tells the daemon itself, which signs only while the switch is
// on.
func macHookup(op string) error {
	params := tree{"op": op}
	if op != "off" {
		st := saved()
		public := map[string]string{}
		for _, k := range st.Keys {
			public[k.Name] = strings.TrimSuffix(k.Public, " "+k.Name)
		}
		hosts := []tree{}
		for _, h := range st.Hosts {
			hosts = append(hosts, tree{"host": h.Host, "key": h.Key, "public": public[h.Key]})
		}
		params["hosts"] = hosts
	}
	raw, err := hostRequest("macHookup", params)
	if err != nil {
		return fmt.Errorf("ssh on this Mac: %w", err)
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
	if text := string(pdk.GetVar(varError)); text != "" {
		stack = append(stack, line("error", text))
	}
	stack = append(stack, keySection(st))
	if len(st.Keys) > 0 {
		stack = append(stack, hostSection(st))
	}
	return tree{"stack": append(stack, macSection(st)...)}
}

func keySection(st status) tree {
	open, chosen := string(pdk.GetVar(varOpen)), string(pdk.GetVar(varKey))
	var in []any
	if len(st.Keys) == 0 {
		in = append(in, text("No key in this vault yet. Bring in one you have, or make a new one."))
	} else {
		rows, selected := []any{}, []string{}
		var public string
		for _, k := range st.Keys {
			from := "brought in"
			if k.Made {
				from = "made here"
			}
			rows = append(rows, tree{"id": rowKey(k.Name), "cells": tree{"key": k.Name, "kind": k.Kind, "from": from, "fingerprint": k.Fingerprint}})
			if k.Name == chosen {
				selected, public = []string{rowKey(k.Name)}, k.Public
			}
		}
		in = append(in, tree{"table": tree{
			"id": keyTable, "columns": []any{column("key", "Key"), column("kind", "Type"), column("from", "From"), column("fingerprint", "Fingerprint")},
			"rows": rows, "select": "single", "sortable": true, "searchable": false, "selected": selected}})
		if public != "" {
			in = append(in, tree{"copyLine": tree{"value": public, "label": "Public key, for the server"}})
		}
	}
	switch {
	case open == formGone && chosen != "":
		var of []string
		for _, h := range st.Hosts {
			if h.Key == chosen {
				of = append(of, h.Host)
			}
		}
		warn := "Remove key " + chosen + " for good? The vault never shows a private key, so without another copy it is lost."
		if len(of) > 0 {
			warn += " These servers go with it: " + strings.Join(of, ", ") + "."
		}
		in = append(in, line("warning", warn), tree{"row": []any{button(btnDelete, "Remove "+chosen+" for good"), button(btnClose, "Keep it")}})
	case open == formBring:
		in = append(in, form(formBring, "Continue",
			nameField("ssh-bring-name", "work"),
			text("The app then asks for the private key, and its passphrase if it has one. Your file stays where it is: delete it yourself once this works.")))
	case open == formMake:
		in = append(in, form(formMake, "Make key",
			nameField("ssh-make-name", "work"),
			text("A new Ed25519 key. Its private half never leaves this vault, so there is no copy of it anywhere else.")))
	default:
		row := []any{button(btnBring, "Bring in a key…"), button(btnMake, "Make a key…")}
		if len(st.Keys) > 0 {
			row = append(row, tree{"button": tree{"id": btnGone, "label": "Remove…", "needs": keyTable}})
		}
		in = append(in, tree{"row": row})
	}
	return tree{"section": tree{"title": "Keys", "children": in}}
}

func hostSection(st status) tree {
	open, chosen := string(pdk.GetVar(varOpen)), string(pdk.GetVar(varHost))
	in := []any{text("These servers log in with a key of this vault, and only that key is offered to them. ssh does what it always did for every other server.")}
	if len(st.Hosts) > 0 {
		rows, selected := []any{}, []string{}
		for i, h := range st.Hosts {
			rows = append(rows, tree{"id": rowHost(i), "cells": tree{"server": h.Host, "key": h.Key}})
			if h.Host == chosen {
				selected = []string{rowHost(i)}
			}
		}
		in = append(in, tree{"table": tree{
			"id": hostTable, "columns": []any{column("server", "Server"), column("key", "Key")},
			"rows": rows, "select": "single", "sortable": true, "searchable": len(rows) > 10, "selected": selected}})
	}
	if open == formHost {
		options := []any{}
		for _, k := range st.Keys {
			options = append(options, tree{"value": k.Name, "label": k.Name})
		}
		return section("Servers", append(in, form(formHost, "Add server",
			field("ssh-host-name", "Server", "github.com"),
			tree{"select": tree{"id": "ssh-host-key", "label": "Key", "value": st.Keys[0].Name, "options": options}},
			text("Type it as you do after ssh: a name, an address, or a Host of your own ssh config. *.example.com stands for all servers under example.com.")))...)
	}
	row := []any{button(btnHost, "Add a server…")}
	if len(st.Hosts) > 0 {
		row = append(row, tree{"button": tree{"id": btnDrop, "label": "Take out", "needs": hostTable}})
	}
	return section("Servers", append(in, tree{"row": row})...)
}

// macSection is the switch for ssh on the computer.
func macSection(st status) []any {
	h := switchState()
	if h.State == "" || (len(st.Keys) == 0 && h.State != "on") {
		return nil
	}
	vault := string(pdk.GetVar(varVault))
	// Git for Windows has an ssh of its own that cannot use a named pipe.
	windows, programs := strings.HasPrefix(h.Agent, "//./pipe/"), "ssh, git and scp"
	if windows {
		programs = "ssh and scp"
	}
	hint := "Off: nothing can log in with these keys. On adds one line to " + h.File + ", so " + programs + " use them for the servers above."
	if h.State == "on" {
		hint = programs + " log in to the servers above through this vault. While " + vault + " is locked, those logins fail."
	}
	in := []any{tree{"switch": tree{"id": switchID, "label": "Use these keys for ssh in Terminal", "value": h.State == "on", "hint": hint}}}
	if windows {
		in = append(in, text("Git for Windows brings an ssh of its own that cannot use these keys."))
		if h.SSH != "" {
			in = append(in, text("This line makes git use the ssh of Windows, for every server."),
				tree{"copyLine": tree{"value": "git config --global core.sshCommand " + h.SSH, "label": "For git"}})
		}
	}
	if h.State == "on" {
		in = append(in,
			text("If your own ssh config names a key file for one of these servers, ssh may still log in with that file."),
			text("A program that does not read your ssh config can use the vault's agent with this setting. It is offered every key of the vault."),
			tree{"copyLine": tree{"value": "SSH_AUTH_SOCK=" + quote(h.Agent), "label": "For other programs"}})
	}
	return []any{section("On this Mac", in...)}
}

func quote(s string) string {
	if strings.ContainsAny(s, " '()&;") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}

func section(title string, in ...any) tree {
	return tree{"section": tree{"title": title, "children": in}}
}

func form(id, submit string, in ...any) tree {
	return tree{"form": tree{"id": id, "submitLabel": submit, "cancel": tree{"id": btnClose, "label": "Cancel"}, "children": in}}
}

func field(id, label, placeholder string) tree {
	return tree{"field": tree{"id": id, "kind": "text", "label": label, "placeholder": placeholder}}
}

// nameField is a name the app makes valid while it is typed.
func nameField(id, placeholder string) tree {
	return tree{"field": tree{"id": id, "kind": "name", "label": "Name", "placeholder": placeholder}}
}

func text(s string) tree { return tree{"text": tree{"value": s, "tone": "muted"}} }

func column(id, label string) tree { return tree{"id": id, "label": label} }

func line(level, text string) tree { return tree{"status": tree{"level": level, "text": text}} }

func button(id, label string) tree { return tree{"button": tree{"id": id, "label": label}} }

func daemonCall(method string, params tree) (json.RawMessage, error) {
	call, err := protocol.NewRequest(protocol.NumberID(nextID.Add(1)), method, params)
	if err != nil {
		return nil, err
	}
	return hostRequest(protocol.MethodDaemon, protocol.DaemonParams{Daemon: "agent", Call: call})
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

// audit puts a line in the vault's activity log.
func audit(event string, fields map[string]string) {
	note, err := protocol.NewNotification(protocol.MethodAudit, protocol.AuditParams{Event: event, Fields: fields})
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
