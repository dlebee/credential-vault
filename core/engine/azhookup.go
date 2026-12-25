//go:build !windows

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/spec/protocol"
)

// Azure CLI's "Use on this Mac" hookup: az in Terminal runs the app's
// helper first, which uses an open vault's sign-in or steps aside for the
// person's own az (cmd/cv/az.go).
//
// On: <root>/bin/az is made a link to the helper, and a marked block that
// puts <root>/bin first on PATH is added at the end of ~/.zshrc. That is
// the file both Terminal and programs that copy the person's shell setup
// (Claude Code) read, after the files that put Homebrew on PATH.
// Off: the link and the block are removed, and ~/.zshrc is again exactly
// what it was. If the app is deleted, the link leads nowhere and the shell
// goes on to the next az.

// azHookupFile is what the switch edits, as the approval names it.
const azHookupFile = "~/.zshrc"

const azHookupBegin = "# >>> credential-vault: az through your open vault (the app adds and removes this block)"

type azHookup struct {
	profile string // ~/.zshrc
	link    string // <root>/bin/az
	helper  string // the app's helper
	home    string
	config  string // <root>/az-mac, az's own folders per vault
}

func (e *Engine) azHookupFor(home string) azHookup {
	return azHookup{
		profile: filepath.Join(home, ".zshrc"),
		link:    filepath.Join(e.root, "bin", "az"),
		helper:  e.helper,
		home:    home,
		config:  filepath.Join(e.root, "az-mac"),
	}
}

// pathDir is <root>/bin as the block's line writes it.
func (a azHookup) pathDir() string {
	return shellPath(filepath.Dir(a.link), a.home)
}

func (a azHookup) block() rcBlock {
	return rcBlock{file: a.profile, begin: azHookupBegin, ours: a.pathDir() + ":",
		line: "export PATH=" + a.pathDir() + `:"$PATH"`}
}

// state is on when our block is in the person's file, else off.
func (a azHookup) state() string { return a.block().state() }

func (a azHookup) on() error {
	if err := a.relink(); err != nil {
		return err
	}
	return a.block().add()
}

func (a azHookup) off() error {
	if dest, err := os.Readlink(a.link); err == nil && (dest == a.helper || filepath.Base(dest) == "cv") {
		if err := os.Remove(a.link); err != nil {
			return err
		}
	}
	if err := os.RemoveAll(a.config); err != nil {
		return err
	}
	return a.block().remove()
}

// relink points <root>/bin/az at the app's helper, wherever the app is now.
func (a azHookup) relink() error {
	if a.helper == "" {
		return errors.New("this build of the app has no command-line helper")
	}
	dest, err := os.Readlink(a.link)
	if err == nil && dest == a.helper {
		return nil
	}
	if err == nil && filepath.Base(dest) != "cv" {
		return fmt.Errorf("%s leads somewhere else: remove it yourself first", a.link)
	}
	if err != nil {
		if _, statErr := os.Lstat(a.link); statErr == nil {
			return fmt.Errorf("%s is not the app's: remove it yourself first", a.link)
		}
	}
	if err := os.MkdirAll(filepath.Dir(a.link), 0o700); err != nil {
		return err
	}
	tmp := a.link + ".cv-tmp"
	_ = os.Remove(tmp)
	if err := os.Symlink(a.helper, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, a.link)
}

func (e *Engine) azMacHookup(_ context.Context, vault, plugin, home, op string, req protocol.Request) (json.RawMessage, error) {
	a := e.azHookupFor(home)
	switch op {
	case "get":
		if a.state() == "on" {
			_ = a.relink() // the app may have moved
		}
	case "on", "off":
		do := a.on
		if op == "off" {
			do = a.off
		}
		if err := do(); err != nil {
			return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
		}
		e.auditHookup(vault, plugin, op, a.profile)
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	return marshalResp(req.ID, map[string]any{"state": a.state(), "file": tildePath(a.profile, home)}, 0, "")
}

// azHookupOffIfLast turns the hookup off when Azure CLI leaves its last
// vault, so nothing of it stays in ~/.zshrc.
func (e *Engine) azHookupOffIfLast(vault string) {
	if len(e.vaultsWith("azure-cli", vault)) > 0 {
		return
	}
	home, err := e.hookupHome()
	if err != nil {
		return
	}
	a := e.azHookupFor(home)
	if a.state() == "on" && a.off() == nil {
		e.auditHookup(vault, "azure-cli", "off", a.profile)
	}
}
