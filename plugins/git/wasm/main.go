//go:build wasip1

// Command wasm is the Git plugin's plugin.wasm. It draws the Hosts,
// Signing keys, and Setup tabs and writes the exported gitconfig files.
package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/plugins/git/gitconfig"
	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	varVault    = "vault"
	varHelper   = "helper"
	varGitAddr  = "gitAddr"
	varSSHAddr  = "sshAddr"
	varHosts    = "hosts"
	varKeys     = "keys"
	varSigning  = "signing"
	varSelected = "selected"
	varKeySel   = "keySel"
	varTab      = "tab"
	varShowAdd  = "showAdd"
	varShowMake = "showMake"
	varGitVer   = "gitVer"
	varLocal    = "local"
	varSetup    = "setup"
	varStatus   = "status"
	varLevel    = "level"
	varProgress = "progress"
	varBusy     = "busy"
	includeLine = "[include] path = ~/.cv/exports/git/config"
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

type hostView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Patterns []string `json:"patterns"`
	Token    string   `json:"token"`
	Push     string   `json:"push"`
	HasPaste bool     `json:"hasPaste"`
	Via      string   `json:"via"`
	Account  string   `json:"account"`
}

type keyView struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Public      string `json:"public"`
	Fingerprint string `json:"fingerprint"`
	Made        string `json:"made"`
	Sign        bool   `json:"sign"`
}

// start records channels and variables, syncs hosts, and writes the export.
//
//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("start params: %w", err))
	}
	git, ok := params.Channels["git"]
	if !ok {
		return fail(fmt.Errorf("start: channel git is missing"))
	}
	ssh, ok := params.Channels["ssh"]
	if !ok {
		return fail(fmt.Errorf("start: channel ssh is missing"))
	}
	pdk.SetVar(varVault, []byte(params.Vault))
	pdk.SetVar(varHelper, []byte(params.Helper))
	pdk.SetVar(varGitAddr, []byte(git.Address))
	pdk.SetVar(varSSHAddr, []byte(ssh.Address))
	pdk.SetVar(varTab, []byte("hosts"))
	hosts := params.Variables["hosts"]
	if err := refresh(hosts); err != nil {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte(err.Error()))
	}
	if err := writeExport(); err != nil {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte(err.Error()))
	}
	loadSetup()
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// stop clears remembered state.
//
//go:wasmexport stop
func stop() int32 {
	for _, k := range []string{varVault, varHelper, varGitAddr, varSSHAddr, varHosts, varKeys, varSigning, varSelected, varKeySel, varTab, varShowAdd, varShowMake, varGitVer, varLocal, varSetup, varStatus, varLevel, varProgress, varBusy} {
		pdk.SetVar(k, nil)
	}
	if err := pdk.OutputJSON(map[string]any{}); err != nil {
		return fail(err)
	}
	return 0
}

// ui returns the Git screen and handles every component event.
//
//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	if err := pdk.InputJSON(&ev); err != nil {
		return fail(fmt.Errorf("ui params: %w", err))
	}
	if err := handleEvent(ev); err != nil {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte(err.Error()))
	}
	if err := pdk.OutputJSON(view()); err != nil {
		return fail(err)
	}
	return 0
}

// merge builds the shared include from every vault's gitconfig.
//
//go:wasmexport merge
func merge() int32 {
	var params protocol.MergeParams
	if err := pdk.InputJSON(&params); err != nil {
		return fail(fmt.Errorf("merge params: %w", err))
	}
	var b strings.Builder
	b.WriteString("# credential-vault git: include every vault\n")
	names := make([]string, 0, len(params.Files))
	for vault := range params.Files {
		names = append(names, vault)
	}
	sort.Strings(names)
	for _, vault := range names {
		fmt.Fprintf(&b, "[include]\n\tpath = %s.gitconfig\n", vault)
	}
	out := map[string]string{"contentBase64": base64.StdEncoding.EncodeToString([]byte(b.String()))}
	if err := pdk.OutputJSON(out); err != nil {
		return fail(err)
	}
	return 0
}

func handleEvent(ev protocol.UIParams) error {
	switch ev.Kind {
	case protocol.UIOpen:
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	case protocol.UISelect:
		if ev.ID == "git-hosts" && len(ev.Rows) > 0 {
			pdk.SetVar(varSelected, []byte(ev.Rows[0]))
			pdk.SetVar(varTab, []byte("hosts"))
		}
		if ev.ID == "ssh-keys" && len(ev.Rows) > 0 {
			pdk.SetVar(varKeySel, []byte(ev.Rows[0]))
			pdk.SetVar(varTab, []byte("keys"))
		}
		return nil
	case protocol.UIClick:
		return handleClick(ev.ID)
	case protocol.UISubmit:
		return handleSubmit(ev)
	case protocol.UINotify:
		return handleNotify(ev)
	default:
		return nil
	}
}

func handleNotify(ev protocol.UIParams) error {
	if ev.Name == "hostsChanged" {
		// A plugin that signs in to git hosts was added or removed: show
		// its hosts and send git there.
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	}
	if ev.Name != "makeKeyDone" {
		return nil
	}
	pdk.SetVar(varProgress, nil)
	pdk.SetVar(varBusy, nil)
	var done struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if len(ev.Params) > 0 {
		_ = json.Unmarshal(ev.Params, &done)
	}
	if !done.OK {
		msg := done.Error
		if msg == "" {
			msg = "could not make a signing key"
		}
		return fmt.Errorf("%s", msg)
	}
	pdk.SetVar(varShowMake, nil)
	if err := refresh(nil); err != nil {
		return err
	}
	return writeExport()
}

func handleClick(id string) error {
	switch id {
	case "git-fix":
		pdk.SetVar(varTab, []byte("setup"))
		if err := storeSet("setup", "shown"); err != nil {
			return err
		}
		pdk.SetVar(varSetup, []byte("shown"))
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte("copy the include line into ~/.gitconfig, then Check setup"))
		return nil
	case "git-check":
		pdk.SetVar(varTab, []byte("setup"))
		loadSetup()
		if string(pdk.GetVar(varSetup)) == "ok" {
			pdk.SetVar(varLevel, []byte("ready"))
			pdk.SetVar(varStatus, []byte("git config includes the vault"))
			return nil
		}
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte("git config is missing the vault include line"))
		return refresh(nil)
	case "setup-done":
		if err := storeSet("setup", "ok"); err != nil {
			return err
		}
		pdk.SetVar(varSetup, []byte("ok"))
		pdk.SetVar(varLevel, []byte("ready"))
		pdk.SetVar(varStatus, []byte("git config includes the vault"))
		pdk.SetVar(varTab, []byte("setup"))
		return nil
	case "add-host-btn":
		pdk.SetVar(varShowAdd, []byte("1"))
		pdk.SetVar(varTab, []byte("hosts"))
		return nil
	case "remove-host":
		id := string(pdk.GetVar(varSelected))
		if id == "" {
			return fmt.Errorf("select a host to remove")
		}
		if _, err := daemon("proxy", "removeHost", map[string]string{"id": id}); err != nil {
			return err
		}
		pdk.SetVar(varSelected, nil)
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	case "paste-token":
		id := string(pdk.GetVar(varSelected))
		if id == "" {
			return fmt.Errorf("select a host first")
		}
		if _, err := daemon("proxy", "prepareSecret", map[string]string{"id": id}); err != nil {
			return err
		}
		result, err := askSecret()
		if err != nil {
			return err
		}
		pdk.SetVar(varStatus, []byte("token "+result))
		pdk.SetVar(varLevel, []byte("ready"))
		return refresh(nil)
	case "make-key-btn":
		pdk.SetVar(varShowMake, []byte("1"))
		pdk.SetVar(varTab, []byte("keys"))
		return nil
	case "use-key":
		id := string(pdk.GetVar(varKeySel))
		if id == "" {
			return fmt.Errorf("select a key first")
		}
		if _, err := daemon("agent", "useKey", map[string]string{"id": id}); err != nil {
			return err
		}
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	case "delete-key":
		id := string(pdk.GetVar(varKeySel))
		if id == "" {
			return fmt.Errorf("select a key first")
		}
		if _, err := daemon("agent", "deleteKey", map[string]string{"id": id}); err != nil {
			return err
		}
		pdk.SetVar(varKeySel, nil)
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	default:
		return nil
	}
}

func handleSubmit(ev protocol.UIParams) error {
	switch ev.ID {
	case "edit-host":
		id := string(pdk.GetVar(varSelected))
		if id == "" {
			return fmt.Errorf("select a host to save")
		}
		token, _ := ev.Values["host-token"].Text()
		push, _ := ev.Values["host-push"].Text()
		if _, err := daemon("proxy", "saveHost", map[string]string{"id": id, "token": token, "push": push}); err != nil {
			return err
		}
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	case "add-host":
		custom, _ := ev.Values["custom-pattern"].Text()
		push, _ := ev.Values["add-push"].Text()
		pattern := strings.ToLower(strings.TrimSpace(custom))
		if pattern == "" || strings.ContainsAny(pattern, "*/: ") {
			return fmt.Errorf("enter one host name, such as git.example.com")
		}
		// Git declares no hosts of its own: a host you add is asked here,
		// with Touch ID, and then applies to the whole vault.
		if err := askHost(pattern+":443", "Git: you added "+pattern+" on its Hosts tab"); err != nil {
			return err
		}
		if _, err := daemon("proxy", "addHost", map[string]string{"pattern": pattern, "token": "auto", "push": push}); err != nil {
			return err
		}
		pdk.SetVar(varShowAdd, nil)
		if err := refresh(nil); err != nil {
			return err
		}
		return writeExport()
	case "make-key":
		name, _ := ev.Values["key-name"].Text()
		pdk.SetVar(varTab, []byte("keys"))
		pdk.SetVar(varProgress, []byte("20"))
		pdk.SetVar(varBusy, []byte("Making a key in the vault"))
		if _, err := daemon("agent", "makeKey", map[string]string{"name": name}); err != nil {
			pdk.SetVar(varProgress, nil)
			pdk.SetVar(varBusy, nil)
			return err
		}
		return nil
	default:
		return nil
	}
}

// askHost asks the vault to let it reach host (Touch ID).
func askHost(host, reason string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodAskHost, protocol.AskHostParams{Host: host, Reason: reason})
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
		return fmt.Errorf("%s was not allowed: %s", host, resp.Error.Message)
	}
	return nil
}

func refresh(hosts []string) error {
	if hosts != nil {
		if _, err := daemon("proxy", "setHosts", map[string]any{"hosts": hosts}); err != nil {
			return err
		}
	}
	// Fresh: the tab shows who signs in to each host now, not 30 s ago.
	raw, err := daemon("proxy", "status", map[string]bool{"fresh": true})
	if err != nil {
		return err
	}
	var st struct {
		LocalToken string     `json:"localToken"`
		Hosts      []hostView `json:"hosts"`
		GitVersion string     `json:"gitVersion"`
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return fmt.Errorf("proxy status: %w", err)
	}
	hb, _ := json.Marshal(st.Hosts)
	pdk.SetVar(varHosts, hb)
	pdk.SetVar(varLocal, []byte(st.LocalToken))
	pdk.SetVar(varGitVer, []byte(st.GitVersion))
	kraw, err := daemon("agent", "listKeys", nil)
	if err != nil {
		return err
	}
	var ks struct {
		Keys    []keyView `json:"keys"`
		Signing keyView   `json:"signing"`
	}
	if err := json.Unmarshal(kraw, &ks); err != nil {
		return fmt.Errorf("agent keys: %w", err)
	}
	kb, _ := json.Marshal(ks.Keys)
	pdk.SetVar(varKeys, kb)
	sb, _ := json.Marshal(ks.Signing)
	pdk.SetVar(varSigning, sb)
	if string(pdk.GetVar(varLevel)) == "" {
		pdk.SetVar(varLevel, []byte("warning"))
		pdk.SetVar(varStatus, []byte("git config is missing the vault include line"))
	}
	return nil
}

func writeExport() error {
	vault := string(pdk.GetVar(varVault))
	addr := string(pdk.GetVar(varGitAddr))
	local := string(pdk.GetVar(varLocal))
	hosts := loadHosts()
	cfgHosts := make([]gitconfig.Host, 0, len(hosts))
	for _, h := range hosts {
		cfgHosts = append(cfgHosts, gitconfig.Host{Patterns: h.Patterns})
	}
	var signing keyView
	_ = json.Unmarshal(pdk.GetVar(varSigning), &signing)
	body := gitconfig.Render(gitconfig.File{
		Vault:   vault,
		GitAddr: addr,
		Local:   local,
		Hosts:   cfgHosts,
		Signing: gitconfig.Signing{Public: signing.Public, Sign: signing.Sign},
		Helper:  strings.TrimSpace(string(pdk.GetVar(varHelper))),
	})
	return exportFile(vault+".gitconfig", body)
}

func view() map[string]any {
	level := string(pdk.GetVar(varLevel))
	if level == "" {
		level = "warning"
	}
	status := string(pdk.GetVar(varStatus))
	if status == "" {
		status = "git config is missing the vault include line"
	}
	st := map[string]any{"level": level, "text": status}
	if level != "ready" {
		st["fixId"] = "git-fix"
	}
	tab := string(pdk.GetVar(varTab))
	if tab == "" {
		tab = "hosts"
	}
	children := []any{
		map[string]any{"row": []any{
			map[string]any{"status": st},
			map[string]any{"button": map[string]any{"id": "git-check", "label": "Check setup"}},
		}},
		map[string]any{"tabs": map[string]any{
			"id":       "git-tabs",
			"selected": tab,
			"tabs": []any{
				map[string]any{"id": "hosts", "label": "Hosts", "children": hostsTab()},
				map[string]any{"id": "keys", "label": "Signing keys", "children": keysTab()},
				map[string]any{"id": "setup", "label": "Setup", "children": setupTab()},
			},
		}},
	}
	if p := string(pdk.GetVar(varProgress)); p != "" {
		label := string(pdk.GetVar(varBusy))
		if label == "" {
			label = "Working in the vault"
		}
		children = append(children, map[string]any{"progress": map[string]any{"value": 20, "label": label}})
	}
	return map[string]any{"stack": children}
}

func hostsTab() []any {
	hosts := loadHosts()
	rows := make([]any, 0, len(hosts))
	for _, h := range hosts {
		rows = append(rows, map[string]any{
			"id": h.ID,
			"cells": map[string]string{
				"host":    h.Name,
				"pattern": strings.Join(h.Patterns, ", "),
				"token":   signedInWith(h),
				"push":    h.Push,
			},
		})
	}
	out := []any{
		map[string]any{"table": map[string]any{
			"id": "git-hosts",
			"columns": []any{
				map[string]any{"id": "host", "label": "Host"},
				map[string]any{"id": "pattern", "label": "Pattern"},
				map[string]any{"id": "token", "label": "Signed in with"},
				map[string]any{"id": "push", "label": "Push"},
			},
			"rows":       rows,
			"select":     "single",
			"sortable":   true,
			"searchable": true,
			"empty":      "no hosts yet",
		}},
	}
	sel := selectedHost()
	if sel.ID == "" {
		out = append(out, map[string]any{"text": map[string]any{"value": "Select a host to change its token source or push.", "tone": "muted"}})
	} else {
		out = append(out,
			map[string]any{"heading": map[string]any{"value": sel.Name, "level": 3}},
			map[string]any{"form": map[string]any{
				"id":          "edit-host",
				"submitLabel": "Save host",
				"children": []any{
					map[string]any{"select": map[string]any{
						"id": "host-token", "label": "Token source", "value": sel.Token,
						"options": tokenOptions(),
					}},
					map[string]any{"select": map[string]any{
						"id": "host-push", "label": "Push", "value": sel.Push,
						"options": []any{
							map[string]any{"value": "denied", "label": "denied"},
							map[string]any{"value": "allowed", "label": "allowed"},
						},
					}},
				},
			}},
			map[string]any{"text": map[string]any{"value": "A plugin in this vault that signs in to the host (GitHub CLI, Azure CLI) gives the token; the token never leaves the vault. With push denied, git push gets 403 from the vault.", "tone": "muted"}},
			map[string]any{"row": []any{
				map[string]any{"button": map[string]any{"id": "remove-host", "label": "Remove host…", "needs": "git-hosts"}},
				map[string]any{"button": map[string]any{"id": "paste-token", "label": "Paste a token…", "needs": "git-hosts"}},
			}},
		)
	}
	out = append(out, map[string]any{"button": map[string]any{"id": "add-host-btn", "label": "Add a host…"}})
	if string(pdk.GetVar(varShowAdd)) == "1" {
		out = append(out, map[string]any{"form": map[string]any{
			"id":          "add-host",
			"submitLabel": "Add host",
			"children": []any{
				map[string]any{"text": map[string]any{"value": "For a host no plugin here signs in to, such as your own Git server. GitHub and Azure DevOps come from GitHub CLI and Azure CLI. Adding asks Touch ID; then paste a token for it.", "tone": "muted"}},
				map[string]any{"field": map[string]any{"id": "custom-pattern", "kind": "text", "label": "Host", "placeholder": "git.example.com"}},
				map[string]any{"select": map[string]any{
					"id": "add-push", "label": "Push", "value": "denied",
					"options": []any{
						map[string]any{"value": "denied", "label": "denied"},
						map[string]any{"value": "allowed", "label": "allowed"},
					},
				}},
			},
		}})
	}
	return out
}

func keysTab() []any {
	keys := loadKeys()
	rows := make([]any, 0, len(keys))
	for _, k := range keys {
		used := "—"
		if k.Sign {
			used = "signs commits"
		}
		rows = append(rows, map[string]any{
			"id": k.ID,
			"cells": map[string]string{
				"key": k.Name, "type": k.Type, "fingerprint": k.Fingerprint, "used": used, "made": k.Made,
			},
		})
	}
	out := []any{
		map[string]any{"text": map[string]any{"value": "Keys made in this vault. The private half never leaves the vault; git on your Mac signs through the agent.", "tone": "muted"}},
		map[string]any{"table": map[string]any{
			"id": "ssh-keys",
			"columns": []any{
				map[string]any{"id": "key", "label": "Key"},
				map[string]any{"id": "type", "label": "Type"},
				map[string]any{"id": "fingerprint", "label": "Fingerprint"},
				map[string]any{"id": "used", "label": "Used for"},
				map[string]any{"id": "made", "label": "Made"},
			},
			"rows": rows, "select": "single", "sortable": true, "searchable": false, "empty": "no key yet",
		}},
	}
	if sel := selectedKey(); sel.Public != "" {
		out = append(out, map[string]any{"copyLine": map[string]any{"value": sel.Public, "label": "Public key"}})
	}
	ssh := string(pdk.GetVar(varSSHAddr))
	helper := strings.TrimSpace(string(pdk.GetVar(varHelper)))
	vault := string(pdk.GetVar(varVault))
	if helper != "" && strings.HasPrefix(helper, "/") {
		cli := helper + " ssh-keygen --vault " + vault
		out = append(out,
			map[string]any{"text": map[string]any{"value": "Use to sign commits writes gpg.format, user.signingkey, commit.gpgsign and gpg.ssh.program into this vault's gitconfig. Those settings replace your own signing key in every repo. git runs the helper with ssh-keygen's arguments (-Y sign -n git -f <public key> <file>). The helper finds the open vault whose agent holds that public key, sets SSH_AUTH_SOCK to that vault's ssh channel, and runs ssh-keygen.", "tone": "muted"}},
			map[string]any{"copyLine": map[string]any{"value": cli, "label": "Helper"}},
		)
	} else {
		out = append(out, map[string]any{"text": map[string]any{"value": "This app did not pass a helper, so the export never sets commit.gpgsign and a plain git commit keeps working. Use to sign commits still writes gpg.format and user.signingkey, which replace your own signing key in every repo. git commit -S then needs SSH_AUTH_SOCK set to this vault's ssh socket.", "tone": "muted"}})
		if ssh != "" {
			out = append(out, map[string]any{"copyLine": map[string]any{"value": ssh, "label": "SSH_AUTH_SOCK"}})
		}
	}
	out = append(out, map[string]any{"row": []any{
		map[string]any{"button": map[string]any{"id": "make-key-btn", "label": "Make a key…"}},
		map[string]any{"button": map[string]any{"id": "use-key", "label": "Use to sign commits", "needs": "ssh-keys"}},
		map[string]any{"button": map[string]any{"id": "delete-key", "label": "Delete…", "needs": "ssh-keys"}},
	}})
	if string(pdk.GetVar(varShowMake)) == "1" {
		out = append(out, map[string]any{"form": map[string]any{
			"id": "make-key", "submitLabel": "Make key",
			"children": []any{
				map[string]any{"field": map[string]any{"id": "key-name", "kind": "text", "label": "Name", "placeholder": "work"}},
			},
		}})
	}
	return out
}

func setupTab() []any {
	vault := string(pdk.GetVar(varVault))
	ver := string(pdk.GetVar(varGitVer))
	if ver == "" {
		ver = "unknown"
	}
	state := "installed"
	if ver == "unknown" {
		state = "missing"
	}
	helper := strings.TrimSpace(string(pdk.GetVar(varHelper)))
	part := vault + "'s own part: ~/.cv/exports/git/" + vault + ".gitconfig (proxy for exact hosts, signing key). A *.domain pattern cannot be an insteadOf rule: git matches a literal URL prefix, not a glob."
	if helper != "" && strings.HasPrefix(helper, "/") {
		part += " After Use to sign commits, git signs through the app helper."
	} else {
		part += " Without a helper the export does not set commit.gpgsign, so a plain git commit keeps working. git commit -S needs SSH_AUTH_SOCK set to this vault's ssh socket."
	}
	return []any{
		map[string]any{"heading": map[string]any{"value": "Your git config", "level": 3}},
		map[string]any{"text": map[string]any{"value": "Add this include to ~/.gitconfig once. It covers every vault.", "tone": "muted"}},
		map[string]any{"copyLine": map[string]any{"value": includeLine}},
		map[string]any{"text": map[string]any{"value": part, "tone": "muted"}},
		map[string]any{"button": map[string]any{"id": "setup-done", "label": "I added the include"}},
		map[string]any{"heading": map[string]any{"value": "Tools", "level": 3}},
		map[string]any{"table": map[string]any{
			"id": "git-tools",
			"columns": []any{
				map[string]any{"id": "tool", "label": "Tool"},
				map[string]any{"id": "version", "label": "Version"},
				map[string]any{"id": "state", "label": "State"},
			},
			"rows": []any{
				map[string]any{"id": "git", "cells": map[string]string{"tool": "git", "version": ver, "state": state}},
			},
			"select": "none", "sortable": false, "searchable": false,
		}},
		map[string]any{"text": map[string]any{"value": "The same git is on the path in this vault's shells.", "tone": "muted"}},
	}
}

func tokenOptions() []any {
	return []any{
		map[string]any{"value": "auto", "label": "the plugin signed in to it, else a pasted token"},
		map[string]any{"value": "paste", "label": "only a token you paste"},
	}
}

// signedInWith says what gives this host's token, for the Hosts table.
func signedInWith(h hostView) string {
	if h.Token != "paste" && h.Via != "" {
		if h.Account != "" {
			return h.Via + " · " + h.Account
		}
		return h.Via
	}
	if h.HasPaste {
		return "pasted token"
	}
	if h.Token == "paste" {
		return "paste a token"
	}
	return "no plugin signed in"
}

func loadHosts() []hostView {
	var hosts []hostView
	_ = json.Unmarshal(pdk.GetVar(varHosts), &hosts)
	for i := range hosts {
		if hosts[i].Token != "paste" {
			hosts[i].Token = "auto" // older proxies said gh or az
		}
	}
	return hosts
}

func loadKeys() []keyView {
	var keys []keyView
	_ = json.Unmarshal(pdk.GetVar(varKeys), &keys)
	return keys
}

func selectedHost() hostView {
	id := string(pdk.GetVar(varSelected))
	for _, h := range loadHosts() {
		if h.ID == id {
			return h
		}
	}
	return hostView{}
}

func selectedKey() keyView {
	id := string(pdk.GetVar(varKeySel))
	for _, k := range loadKeys() {
		if k.ID == id {
			return k
		}
	}
	return keyView{}
}

func loadSetup() {
	v, err := storeGet("setup")
	if err != nil || v == "" {
		pdk.SetVar(varSetup, []byte("missing"))
		return
	}
	pdk.SetVar(varSetup, []byte(v))
	if v == "ok" {
		pdk.SetVar(varLevel, []byte("ready"))
		pdk.SetVar(varStatus, []byte("git config includes the vault"))
	}
}

func daemon(name, method string, params any) (json.RawMessage, error) {
	id := nextID.Add(1)
	raw := json.RawMessage(`{}`)
	if params != nil {
		b, err := json.Marshal(params)
		if err != nil {
			return nil, err
		}
		raw = b
	}
	call, err := protocol.NewRequest(protocol.NumberID(id), method, raw)
	if err != nil {
		return nil, fmt.Errorf("%s request: %w", method, err)
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{Daemon: name, Call: call})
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

func exportFile(name, content string) error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodExport, protocol.ExportParams{
		Name:          name,
		ContentBase64: base64.StdEncoding.EncodeToString([]byte(content)),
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
		return fmt.Errorf("export: %s", resp.Error.Message)
	}
	return nil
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
		return "", nil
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

func askSecret() (string, error) {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), "askSecret", map[string]string{
		"daemon":  "proxy",
		"channel": "secret",
		"reason":  "Git needs a token for the selected host",
		"label":   "token",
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
	if result.Result != "delivered" && result.Result != "cancelled" {
		return "", fmt.Errorf("askSecret result %q", result.Result)
	}
	return result.Result, nil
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

func fail(err error) int32 {
	pdk.SetError(err)
	return 1
}
