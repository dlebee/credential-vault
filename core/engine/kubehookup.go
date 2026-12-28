package engine

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kubernetes' "Use on this Mac" hookup: kubectl's default kubeconfig,
// ~/.kube/config, becomes a link to Kubernetes' shared export, which
// lists the clusters of every unlocked vault that shares them.
//
// On: the person's ~/.kube/config (a file, a link, or nothing) is renamed
// to ~/.kube/config.credential-vault-original, never opened for writing,
// and a copy is kept in <root>/kube-hookup/backup. Then the link is made.
// Off: the link is removed and the original is renamed back, so the file
// is exactly as it was. Anything at ~/.kube/config that is not the app's
// own link is never removed. On Windows the "link" is a file the app keeps
// equal to the export (kubelink_windows.go).

const kubeAsideSuffix = ".credential-vault-original"

type kubeHookup struct {
	path   string // ~/.kube/config
	target string // <root>/exports/kubernetes/kube/config
	backup string // <root>/kube-hookup/backup
	// inHome runs what touches path with the person's rights (Engine.inHome).
	// target and backup are the app's own and stay outside it.
	inHome func(func() error) error
}

func (e *Engine) kubeHookupFor(home string) kubeHookup {
	return kubeHookup{
		path:   filepath.Join(home, ".kube", "config"),
		target: filepath.Join(e.root, "exports", "kubernetes", "kube", "config"),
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

func (e *Engine) kubeMacHookup(vault, plugin, home, op string, req protocol.Request) (json.RawMessage, error) {
	k := e.kubeHookupFor(home)
	switch op {
	case "get":
	case "on":
		if err := k.on(); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		e.auditHookup(vault, plugin, "on", k.path)
	case "off":
		if err := k.off(); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		e.auditHookup(vault, plugin, "off", k.path)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	return marshalResp(req.ID, map[string]any{"state": k.state(), "file": tildePath(k.path, home), "include": tildePath(k.target, home), "owner": tildePath(k.otherOwner(), home), "original": tildePath(k.aside(), home)}, 0, "")
}

// refreshKubeHookup brings ~/.kube/config up to the shared export where it is
// a copy and not a link.
func (e *Engine) refreshKubeHookup() {
	home, err := e.hookupHome()
	if err != nil {
		return
	}
	if err := e.kubeHookupFor(home).refresh(); err != nil {
		log.Printf("kubernetes: update ~/.kube/config: %v", err)
	}
}

// kubeHookupOffIfLast turns the hookup off when Kubernetes leaves its last
// vault, so ~/.kube/config never stays a link to a file that is gone.
func (e *Engine) kubeHookupOffIfLast(vault string) {
	if len(e.vaultsWith("kubernetes", vault)) > 0 {
		return
	}
	home, err := e.hookupHome()
	if err != nil {
		return
	}
	k := e.kubeHookupFor(home)
	if k.state() == "on" && k.off() == nil {
		e.auditHookup(vault, "kubernetes", "off", k.path)
	}
}
