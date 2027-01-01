package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kubernetes' "Use on this Mac" hookup: kubectl's default kubeconfig,
// ~/.kube/config, becomes a link to <root>/kube-hookup/config, which lists the
// clusters of every open vault whose switch is on, in the person's order. The
// link comes with the first vault that is on and goes with the last.
//
// The shared export is another file, for people who set KUBECONFIG themselves:
// what is in it is for the plugin's own switch to say (kubemerge.go). An
// earlier version linked to it; such a link is taken to the app's file.
//
// On: the person's ~/.kube/config (a file, a link, or nothing) is renamed
// to ~/.kube/config.credential-vault-original, never opened for writing,
// and a copy is kept in <root>/kube-hookup/backup. Then the link is made.
// Off: the link is removed and the original is renamed back, so the file
// is exactly as it was. Anything at ~/.kube/config that is not the app's
// own link is never removed. On Windows the "link" is a file the app keeps
// equal to the app's (kubelink_windows.go).

const kubeAsideSuffix = ".credential-vault-original"

type kubeHookup struct {
	path   string // ~/.kube/config
	target string // <root>/kube-hookup/config
	old    string // <root>/exports/kubernetes/kube/config, an earlier version's
	backup string // <root>/kube-hookup/backup
	// inHome runs what touches path with the person's rights (Engine.inHome).
	// target and backup are the app's own and stay outside it.
	inHome func(func() error) error
}

func (e *Engine) kubeHookupFor(home string) kubeHookup {
	return kubeHookup{
		path:   filepath.Join(home, ".kube", "config"),
		target: filepath.Join(e.root, "kube-hookup", "config"),
		old:    filepath.Join(e.root, "exports", "kubernetes", "kube", "config"),
		backup: filepath.Join(e.root, "kube-hookup", "backup"),
		inHome: e.inHome,
	}
}

func (k kubeHookup) aside() string { return k.path + kubeAsideSuffix }

func (k kubeHookup) home(f func() error) error {
	if k.inHome == nil {
		return f()
	}
	return k.inHome(f)
}

func (k kubeHookup) exists(path string) error {
	return k.home(func() error { _, err := os.Lstat(path); return err })
}

func (k kubeHookup) rename(from, to string) error {
	return k.home(func() error { return os.Rename(from, to) })
}

// open opens a file of the person's. It stays usable afterwards.
func (k kubeHookup) open(path string, flag int, mode os.FileMode) (f *os.File, err error) {
	err = k.home(func() (err error) { f, err = os.OpenFile(path, flag, mode); return err })
	return f, err
}

// state is on (our link is there), other (another copy of the app, with
// its own data folder, has the switch on), conflict (our original is set
// aside but ~/.kube/config is something else: put back by hand or replaced
// by a tool) or off.
func (k kubeHookup) state() string {
	if k.linked() {
		return "on"
	}
	if k.otherOwner() != "" {
		return "other"
	}
	if err := k.exists(k.aside()); err == nil {
		return "conflict"
	}
	return "off"
}

func (k kubeHookup) on() error {
	switch k.state() {
	case "on":
		return nil
	case "other":
		return k.takeOver()
	case "conflict":
		return fmt.Errorf("%s is still there from an earlier switch: move it back to %s yourself first", k.aside(), k.path)
	}
	if err := k.home(func() error { return os.MkdirAll(filepath.Dir(k.path), 0o755) }); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.target), 0o700); err != nil {
		return err
	}
	had := false
	if err := k.exists(k.path); err == nil {
		had = true
		if err := k.keepBackup(); err != nil {
			return fmt.Errorf("back up %s: %w", k.path, err)
		}
		if err := k.rename(k.path, k.aside()); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := k.link(); err != nil {
		if had {
			_ = k.rename(k.aside(), k.path)
		}
		return err
	}
	return nil
}

// takeOver moves ~/.kube/config from another copy of the app to this one.
// The person's own file is already set aside by that copy and stays where
// it is: it comes back when this copy's switch goes off.
func (k kubeHookup) takeOver() error {
	theirs, err := k.linkDest()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(k.target), 0o700); err != nil {
		return err
	}
	if err := k.unlink(); err != nil {
		return err
	}
	if err := k.link(); err != nil {
		_ = k.home(func() error { return os.Symlink(theirs, k.path) })
		return err
	}
	return nil
}

// keepBackup copies the person's file (what a link points at, for a link)
// into the app's folder, in case the set-aside file is lost.
func (k kubeHookup) keepBackup() error {
	if err := os.MkdirAll(filepath.Dir(k.backup), 0o700); err != nil {
		return err
	}
	src, err := k.open(k.path, os.O_RDONLY, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil // a link to nothing: nothing to copy
	}
	if err != nil {
		return err
	}
	defer src.Close()
	dst, err := os.OpenFile(k.backup, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(dst, src); err != nil {
		dst.Close()
		return err
	}
	return dst.Close()
}

func (k kubeHookup) off() error {
	if k.state() != "on" {
		return nil
	}
	if err := k.unlink(); err != nil {
		return err
	}
	if err := k.exists(k.aside()); err == nil {
		return k.rename(k.aside(), k.path)
	}
	return nil
}

// kubeMacHookup answers the vault's switch. approve asks the person before it
// goes on.
func (e *Engine) kubeMacHookup(vault, plugin, home, op string, req protocol.Request, approve func() error) (json.RawMessage, error) {
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	k := e.kubeHookupFor(home)
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	switch op {
	case "get":
	case "on":
		link, was := k.state(), e.switchOn(kubePlugin, vault)
		if link == "on" && was {
			break
		}
		if link != "conflict" {
			e.toolMu.Unlock()
			err := approve()
			e.toolMu.Lock()
			if err != nil {
				return fail(err)
			}
		}
		if err := k.on(); err != nil {
			return fail(err)
		}
		if link != "on" {
			// The link was gone, so no vault was in use: this turns on one.
			if err := e.switchOffOthers(kubePlugin, ""); err != nil {
				return fail(errors.Join(err, k.off()))
			}
		}
		err := e.switchSet(kubePlugin, vault, true)
		if err != nil && link != "on" {
			err = errors.Join(err, k.off())
		}
		if err == nil {
			err = e.followKube(home)
		}
		if err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, "on", k.path)
	case "off":
		if err := e.kubeOff(vault, home); err != nil {
			return fail(err)
		}
		e.auditHookup(vault, plugin, "off", k.path)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	state := k.state()
	if state == "on" && !e.switchOn(kubePlugin, vault) {
		state = "off"
	}
	return marshalResp(req.ID, map[string]any{"state": state, "perVault": true, "file": tildePath(k.path, home), "include": tildePath(k.target, home), "owner": tildePath(k.otherOwner(), home), "original": tildePath(k.aside(), home)}, 0, "")
}

// kubeOff takes the vault out of kubectl's file, and with the last vault puts
// the person's own file back. The caller holds toolMu.
func (e *Engine) kubeOff(vault, home string) error {
	if err := e.switchSet(kubePlugin, vault, false); err != nil {
		return err
	}
	if len(e.switchVaults(kubePlugin)) > 0 {
		return e.followKube(home)
	}
	k := e.kubeHookupFor(home)
	if err := k.off(); err != nil {
		return err
	}
	return hookupRemove(k.target)
}

// kubeHookupDrop takes back the switch of a vault that Kubernetes left, so
// ~/.kube/config never stays a link to a file that is gone.
func (e *Engine) kubeHookupDrop(vault string) error {
	e.toolMu.Lock()
	defer e.toolMu.Unlock()
	home, err := e.hookupHome()
	if err != nil {
		return nil // no window came: the next one brings it in line
	}
	was := e.kubeHookupFor(home).state() == "on" && e.switchOn(kubePlugin, vault)
	err = e.kubeOff(vault, home)
	if was && err == nil {
		e.auditHookup(vault, kubePlugin, "off", e.kubeHookupFor(home).path)
	}
	return err
}

// kubeVaultFile is the vault's own kubeconfig.
func (e *Engine) kubeVaultFile(vault string) string {
	return filepath.Join(e.root, "exports", "kubernetes", "kube", vault+".config")
}

// kubeLegacy are the vaults kubectl on the computer used before each vault had
// its switch: with the link there, those that were in the shared kubeconfig.
// Nothing vouches for the link, and nothing has to: a program that can make it
// can just as well name the exported file in KUBECONFIG.
func (e *Engine) kubeLegacy(home string) []string {
	k := e.kubeHookupFor(home)
	if _, err := os.Stat(k.target); err == nil || !k.linked() {
		return nil
	}
	return slices.DeleteFunc(e.vaultNamesWith(kubePlugin), func(v string) bool {
		body, err := os.ReadFile(e.kubeVaultFile(v))
		return err == nil && kubeMark(body) == "off"
	})
}

// followKube writes the app's kubeconfig and brings ~/.kube/config to it. The
// caller holds toolMu.
func (e *Engine) followKube(home string) error {
	k := e.kubeHookupFor(home)
	var open []string
	if e.canCheck() {
		on := e.switchVaults(kubePlugin)
		if len(e.switchRecords(kubePlugin)) == 0 && e.switchesMoved(kubePlugin) {
			// Nothing is on: a link that is still there has no switch behind it.
			return errors.Join(k.off(), hookupRemove(k.target))
		}
		open = slices.DeleteFunc(on, func(v string) bool { return !e.isOpen(v) })
	} else if _, err := os.Stat(k.target); err != nil {
		return nil // not ours to write before a switch can be read
	}
	files := map[string][]byte{}
	for _, v := range open {
		if body, err := os.ReadFile(e.kubeVaultFile(v)); err == nil && kubeMark(body) != "locked" {
			files[v] = body
		}
	}
	open = slices.DeleteFunc(open, func(v string) bool { return files[v] == nil })
	if err := hookupWrite(k.target, e.renderKube(kubePlugin, open, files)); err != nil {
		return err
	}
	if err := k.toTarget(); err != nil {
		return err
	}
	return k.refresh()
}
