package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/dlebee/credential-vault/core/gitconfig"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// "Use on this Mac" hookups: a plugin's switch that points a tool on the
// Mac at the vault. The app does the edit, never plugin.wasm, and only for
// a fixed hookup tied to one official plugin. Every hookup is off until
// the person turns it on, and turning it off removes exactly what was added.
// Turning one on takes the person's Touch ID through the app's own
// approver: a click is only an event plugin.wasm receives, so plugin.wasm
// asking for "on" is not the person's consent. Turning one off is free.
//
// Each switch belongs to one vault, and the app's own record says that it is
// on (switches.go). What is shared, an edit of a file of the person's, comes
// with the first vault that is on and goes with the last. Where a tool can use
// one vault only, the person's order picks it (vaultorder.go).
//
// git: a marked include block in ~/.gitconfig pointing at a file of the app's
// that includes the vaults whose switch is on (follow.go).
//
// kubernetes: ~/.kube/config becomes a link to a kubeconfig of the app's with
// the open vaults whose switch is on (see kubehookup.go). The person's own
// file is set aside and put back unchanged when the last switch goes off.
//
// azure-cli: <root>/bin/az becomes a link to the app's helper, and a
// marked block in ~/.zshrc puts <root>/bin first on PATH (azhookup.go).
// On
// Windows it is a program first on the system PATH (azhookup_windows.go).
//
// wrangler: two environment settings send wrangler to an address of the app's,
// which passes it on to a vault (wranglerhookup.go).
//
// ssh: the servers the person chose log in through the vault's agent, with a
// config of the app's own that ~/.ssh/config includes (sshhookup.go).
//
// kevaso: the vault's clusters become contexts in kvo's own config, beside
// the person's (kevasohookup.go).
//
// kevaso-admin: a cluster's folder goes through the vault in kvoadm, until the
// vault locks (kevasoadminhookup.go).

const (
	hookupBegin = "# >>> credential-vault: git through your vaults (the app adds and removes this block)"
	hookupEnd   = "# <<< credential-vault"
)

// macHookupParams is the macHookup request: op get, on or off, and for
// ssh and kevaso sync.
type macHookupParams struct {
	Op string `json:"op"`
	// Follow says that the plugin takes the app's placeholder, and Token is
	// the one its vault has now (wrangler).
	Follow bool   `json:"follow,omitempty"`
	Token  string `json:"token,omitempty"`
	// Hosts are the servers of the vault's keys (ssh, op on and sync).
	Hosts []sshHost `json:"hosts,omitempty"`
	// Clusters are the clusters the vault is signed in to (kevaso, op on
	// and sync).
	Clusters []string `json:"clusters,omitempty"`
	// Cluster is the one cluster to switch, and Dir its folder on the
	// computer (kevaso-admin, op on and off; Dir for on).
	Cluster string `json:"cluster,omitempty"`
	Dir     string `json:"dir,omitempty"`
}

// hookupHome is the home folder whose ~/.gitconfig is edited. Tests set HOME.
func (e *Engine) hookupHome() (string, error) {
	if e.home != nil {
		return e.home()
	}
	if h := os.Getenv("HOME"); h != "" {
		return h, nil
	}
	return os.UserHomeDir()
}

// inHome runs f, which works in the person's home folder, with their rights.
func (e *Engine) inHome(f func() error) error {
	if e.asUser == nil {
		return f()
	}
	return e.asUser(f)
}

func (e *Engine) hostMacHookup(ctx context.Context, vault, plugin string, m *manifest.Manifest, req protocol.Request) (json.RawMessage, error) {
	if m == nil || (m.ID != "git" && m.ID != "kubernetes" && m.ID != "azure-cli" && m.ID != "wrangler" && m.ID != sshPlugin && m.ID != kevasoPlugin && m.ID != kevasoAdminPlugin) || !strings.EqualFold(m.Repository, manifest.OfficialRepository) {
		return marshalResp(req.ID, nil, protocol.CodeMethodNotFound, "this plugin has no Mac hookup")
	}
	var p macHookupParams
	if err := json.Unmarshal(req.Params, &p); err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "invalid macHookup params")
	}
	home, err := e.hookupHome()
	if err != nil {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	if p.Op != "get" {
		defer e.followSoon()
	}
	if m.ID == "kubernetes" {
		return e.kubeMacHookup(vault, plugin, home, p.Op, req, func() error {
			return e.approveHookup(ctx, vault, plugin, m, "kubectl", "~/.kube/config")
		})
	}
	if m.ID == "azure-cli" {
		return e.azMacHookup(ctx, vault, plugin, home, p.Op, req, func() error {
			return e.approveHookup(ctx, vault, plugin, m, "az", azHookupFile)
		})
	}
	if m.ID == "wrangler" {
		return e.wranglerMacHookup(ctx, vault, plugin, home, p, req, func() error {
			return e.approveHookup(ctx, vault, plugin, m, "wrangler", wranglerHookupFile)
		})
	}
	if m.ID == sshPlugin {
		return e.sshMacHookup(vault, home, p, req,
			func(reason string) error { return e.approveUse(ctx, vault, reason) },
			func(w switchWord) (bool, error) { return e.tellSwitch(ctx, vault, sshPlugin, sshDaemon, w) })
	}
	if m.ID == kevasoPlugin {
		return e.kevasoMacHookup(vault, home, p, req,
			func(reason string) error {
				note, err := e.kevasoAdminsNote(ctx, vault)
				if err != nil {
					return err
				}
				return e.approveUse(ctx, vault, reason+note)
			},
			func(on bool) error { return e.kevasoTell(ctx, vault, on) })
	}
	if m.ID == kevasoAdminPlugin {
		sess := e.session(vault)
		if sess == nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, "vault is locked")
		}
		return e.kevasoAdminMacHookup(vault, home, p, req, kevasoAdminVault{
			approve: func(reason string) error { return e.approveUse(ctx, vault, reason) },
			cas:     func() (map[string]string, error) { return e.kevasoAdminCAs(ctx, sess) },
			about: func(cluster string) ([]string, string, error) {
				all, err := e.kevasoAdminSignIns(ctx, sess)
				for _, c := range all {
					if c.Name == cluster {
						return c.Servers, c.Cert, err
					}
				}
				return nil, "", err
			},
			tell: e.kevasoAdminTell(ctx, vault),
			open: func() bool { return e.session(vault) == sess },
		})
	}
	return e.gitMacHookup(vault, plugin, home, p.Op, req, func() error {
		return e.approveHookup(ctx, vault, plugin, m, "git", "~/.gitconfig")
	})
}

// gitMacHookup answers Git's switch. approve asks the person before it goes on.
func (e *Engine) gitMacHookup(vault, plugin, home, op string, req protocol.Request, approve func() error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	path, include := filepath.Join(home, ".gitconfig"), e.gitInclude()
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	// state is the vault's: on needs the block and the record. manual is the
	// shared export included by hand, which is for every vault and which off
	// leaves alone.
	state := func() (block, state string, err error) {
		err = e.inHome(func() (err error) { block, err = e.gitBlockState(path, home); return err })
		if state = block; block == "on" && !e.switchOn(gitPlugin, vault) {
			state = "off"
		}
		return block, state, err
	}
	block, now, err := state()
	if err != nil {
		return fail(err)
	}
	switch op {
	case "get":
	case "on":
		if now != "off" {
			break // already on, or added by hand: nothing to change
		}
		e.toolMu.Unlock()
		err := approve()
		e.toolMu.Lock()
		if err != nil {
			return fail(err)
		}
		if block != "on" {
			// The person took the block out by hand: this turns on one vault.
			if err := e.switchOffOthers(gitPlugin, ""); err != nil {
				return fail(err)
			}
		}
		if err := e.switchSet(gitPlugin, vault, true); err != nil {
			return fail(err)
		}
		if err = e.followGit(home); err == nil {
			err = e.inHome(func() error { return gitHookupOn(path, include) })
		}
		if err != nil {
			return fail(errors.Join(err, e.switchSet(gitPlugin, vault, false)))
		}
		e.auditHookup(vault, plugin, "on", path)
	case "off":
		if err := e.gitOff(vault, home); err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, "off", path)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	if _, now, err = state(); err != nil {
		return fail(err)
	}
	return marshalResp(req.ID, map[string]any{"state": now, "perVault": true, "file": tildePath(path, home), "include": tildePath(include, home)}, 0, "")
}

// gitOff takes the vault out of git's file, and the block out of ~/.gitconfig
// with the last vault. The caller holds toolMu.
func (e *Engine) gitOff(vault, home string) error {
	if err := e.switchSet(gitPlugin, vault, false); err != nil {
		return err
	}
	if len(e.switchVaults(gitPlugin)) > 0 {
		return e.followGit(home)
	}
	path := filepath.Join(home, ".gitconfig")
	err := e.inHome(func() error {
		raw, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		if err != nil {
			return err
		}
		if block := gitBlock(string(raw)); gitNames(block, e.gitInclude(), home) || gitNames(block, e.gitShared(), home) {
			return gitHookupOff(path)
		}
		return nil
	})
	if err != nil {
		return err
	}
	return hookupRemove(e.gitInclude())
}

// gitHookupDrop takes back the switch of a vault that Git left.
func (e *Engine) gitHookupDrop(vault string) error {
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	if !slices.Contains(e.switchRecords(gitPlugin), vault) {
		return nil
	}
	home, err := e.hookupHome()
	if err != nil {
		return err
	}
	return e.gitOff(vault, home)
}

// approveHookup asks the person, with the app's own Touch ID prompt, to
// let tool on this Mac use the vault through plugin. Only Approved passes.
func (e *Engine) approveHookup(ctx context.Context, vault, plugin string, m *manifest.Manifest, tool, file string) error {
	name := m.Name
	if name == "" {
		name = plugin
	}
	return e.approveUse(ctx, vault, fmt.Sprintf("Let %s on "+device.This+" use vault %s through plugin %s (%s): the app adds it to %s.", tool, vault, name, plugin, file))
}

var errUseNotApproved = errors.New("Use on " + device.This + " was not approved")

// approveUse asks the person for a "Use on this Mac" switch. Only Approved
// passes.
func (e *Engine) approveUse(ctx context.Context, vault, reason string) error {
	if e.approver == nil {
		return errors.New("Use on " + device.This + " needs an approval, and no approver is set")
	}
	res, err := e.approver.Approve(ctx, biometric.Request{Vault: vault, Reason: reason})
	if err != nil {
		return err
	}
	if res != biometric.Approved {
		return errUseNotApproved
	}
	return nil
}

// gitBlockState is on (our block is there), manual (the shared export is
// included, but not by our block: added by hand, which off leaves alone) or
// off. Another copy of the app, with its own folder, may have the block: that
// is off, and switching on takes it over.
func (e *Engine) gitBlockState(path, home string) (string, error) {
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "off", nil
	}
	if err != nil {
		return "", err
	}
	text := string(raw)
	block := gitBlock(text)
	switch {
	case gitNames(block, e.gitInclude(), home) || gitNames(block, e.gitShared(), home):
		return "on", nil
	case block == "" && gitNames(text, e.gitShared(), home):
		return "manual", nil
	}
	return "off", nil
}

// gitBlock is our block in a git config, from its first line, or "". One
// without its last line goes on to the end of the file. The first line is read
// the way gitHookupOff finds it, so a block that reads as on can be taken out,
// or is refused as changed, and never silently left.
func gitBlock(text string) string {
	at := 0
	for _, l := range strings.SplitAfter(text, "\n") {
		if gitconfig.HasBlock(l, hookupBegin) {
			rest := text[at:]
			if end := strings.Index(rest, hookupEnd); end >= 0 {
				rest = rest[:end]
			}
			return rest
		}
		at += len(l)
	}
	return ""
}

// gitNames reports whether a git config's text has the path include.
func gitNames(text, include, home string) bool {
	for _, p := range []string{include, strings.Trim(quoteGitPath(include), `"`), tildePath(include, home)} {
		if strings.Contains(text, p) {
			return true
		}
	}
	return false
}

// gitHookupOn puts the app's block in the git config at path, in place of one
// that is there. The file is changed as git changes it (gitconfig.Edit): under
// git's own lock, so a git config command at the same moment is not lost, and
// through a link.
func gitHookupOn(path, include string) error {
	return gitconfig.Edit(path, func(text string) (string, error) {
		if gitNames(gitBlock(text), include, "") {
			return text, nil
		}
		text, err := gitconfig.RemoveBlock(text, hookupBegin, hookupEnd)
		if err != nil {
			return "", fmt.Errorf("the block in %s was changed: remove its lines yourself", path)
		}
		if text != "" && !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		return text + fmt.Sprintf("%s\n[include]\n\tpath = %s\n%s\n", hookupBegin, quoteGitPath(include), hookupEnd), nil
	})
}

func gitHookupOff(path string) error {
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return gitconfig.Edit(path, func(text string) (string, error) {
		out, err := gitconfig.RemoveBlock(text, hookupBegin, hookupEnd)
		if err != nil {
			return "", fmt.Errorf("the block in %s was changed: remove its lines yourself", path)
		}
		return out, nil
	})
}

// writeKeepingMode replaces path atomically, keeping its mode (0644 new), and
// on Windows its access rights.
func writeKeepingMode(path, text string) error {
	tmp := path + ".cv-tmp"
	_ = os.Remove(tmp)
	var f *os.File
	fi, err := os.Stat(path)
	if err == nil {
		f, err = createLike(path, tmp, fi.Mode().Perm())
	} else {
		f, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	}
	if err != nil {
		return err
	}
	_, err = f.WriteString(text)
	if err = errors.Join(err, f.Close()); err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
	}
	return err
}

// quoteGitPath quotes a path for a git config value when it has spaces.
func quoteGitPath(p string) string {
	if strings.ContainsAny(p, " \t#;\"\\") {
		return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(p) + `"`
	}
	return p
}

func tildePath(p, home string) string {
	if home != "" && strings.HasPrefix(p, home+string(filepath.Separator)) {
		return "~" + filepath.ToSlash(strings.TrimPrefix(p, home))
	}
	return p
}

func (e *Engine) auditHookup(vault, plugin, op, path string) {
	log, err := e.logFor(vault)
	if err != nil {
		return
	}
	_, _ = log.Append(audit.Entry{Vault: vault, Plugin: plugin, Kind: "mac.hookup." + op, Fields: map[string]string{"file": path}})
}

// macSwitchCall tells a daemon whether its switch is on (tellSwitch).
const macSwitchCall = "macSwitch"

// switchWord is what the app tells a daemon about its switch.
type switchWord struct {
	On  bool   `json:"on"`
	ID  string `json:"id,omitempty"`  // of the approval
	New bool   `json:"new,omitempty"` // the person approved it just now
	// Clusters are what Kevaso Admin's is on for, each with its CA.
	Clusters map[string]string `json:"clusters,omitempty"`
}

// tellSwitch gives a plugin's daemon the state of its switch, and returns the
// one the daemon has now.
func (e *Engine) tellSwitch(ctx context.Context, vault, plugin, daemon string, word switchWord) (bool, error) {
	sess := e.session(vault)
	if sess == nil {
		return false, errors.New("vault is locked")
	}
	call, err := protocol.NewRequest(protocol.NumberID(1), macSwitchCall, word)
	if err != nil {
		return false, err
	}
	resp, err := sess.control.Call(ctx, plugin, daemon, call)
	if err != nil {
		return false, err
	}
	if resp.Error != nil {
		return false, errors.New(resp.Error.Message)
	}
	var now struct {
		On bool `json:"on"`
	}
	err = json.Unmarshal(resp.Result, &now)
	return now.On, err
}

// hookupWrite puts a file there in one step, unless it is there already.
func hookupWrite(path string, body []byte) error {
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, body) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	_ = os.Remove(tmp)
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// hookupRemove takes a file away that may not be there.
func hookupRemove(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}
