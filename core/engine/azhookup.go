//go:build !windows

package engine

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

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
//
// Whether the switch is on is the app's own record (azrecord.go), never
// the block: any program can write a block. A block of ours without the
// record is a leftover and is taken out.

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

// state is on when our block is in the person's file, else off. It says
// what Terminal will find, not that the switch is on.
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

// azMacHookup answers the switch. approve asks the person; it is called
// before the switch goes from off to on, and at no other time.
func (e *Engine) azMacHookup(_ context.Context, vault, plugin, home, op string, req protocol.Request, approve func() error) (json.RawMessage, error) {
	a := e.azHookupFor(home)
	fail := func(err error) (json.RawMessage, error) {
		return marshalResp(req.ID, nil, protocol.CodeInternalError, err.Error())
	}
	azMu.Lock()
	defer azMu.Unlock()
	switch op {
	case "get":
		switch e.azRecordState(vault) {
		case azRecordOn:
			_ = a.relink()      // the app may have moved
			_ = a.block().add() // or the block was taken out by hand
		case azRecordNone:
			e.azLeftoverOff(vault, plugin, a)
		}
	case "on":
		if e.azRecordState(vault) != azRecordOn {
			// The prompt is not held under the lock: another vault's tab
			// may read the switch meanwhile.
			azMu.Unlock()
			err := approve()
			azMu.Lock()
			if err != nil {
				return fail(err)
			}
		}
		if err := a.on(); err != nil {
			return fail(err)
		}
		if !e.azOn(vault) {
			if err := e.writeAZRecord(); err != nil {
				_ = a.off()
				return fail(fmt.Errorf("az in Terminal was not switched on: %w", err))
			}
			e.azServeAgain()
			e.azTellAll(vault, false)
		}
		e.auditHookup(vault, plugin, op, a.profile)
	case "off":
		// The record goes first: the switch is off even when the block
		// cannot be taken out.
		was := e.azOn(vault)
		if err := e.removeAZRecord(); err != nil {
			return fail(err)
		}
		e.azStopServing()
		e.auditHookup(vault, plugin, op, a.profile)
		err := a.off()
		if was {
			// After an error the plugin whose tab was used stops there, so it
			// is told as well.
			e.azTellAll(vault, err != nil)
		}
		if err != nil {
			return fail(err)
		}
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	state := "off"
	if e.azOn(vault) {
		state = "on"
	}
	return marshalResp(req.ID, map[string]any{"state": state, "file": tildePath(a.profile, home)}, 0, "")
}

// azLeftoverOff takes out a block of ours that no record stands behind:
// one left by a version that kept no record, or written by another
// program. The caller holds azMu.
func (e *Engine) azLeftoverOff(vault, plugin string, a azHookup) {
	if a.state() == "on" && a.off() == nil {
		e.auditHookup(vault, plugin, "off", a.profile)
	}
}

// azHookupOffIfLast removes az's own folder of a vault that Azure CLI left,
// and turns the hookup off when that was its last vault, so nothing of it
// stays in ~/.zshrc.
func (e *Engine) azHookupOffIfLast(vault string) {
	if vault != "" {
		_ = os.RemoveAll(filepath.Join(e.root, "az-mac", vault))
	}
	if len(e.vaultsWith("azure-cli", vault)) > 0 {
		return
	}
	home, err := e.hookupHome()
	if err != nil {
		return
	}
	a := e.azHookupFor(home)
	azMu.Lock()
	defer azMu.Unlock()
	if e.azRecordState(vault) == azRecordNone && a.state() == "off" {
		return
	}
	if e.removeAZRecord() == nil && a.off() == nil {
		e.auditHookup(vault, "azure-cli", "off", a.profile)
	}
}

// shellPath is path for a line of the shell file, through $HOME when it can.
func shellPath(path, home string) string {
	if t := tildePath(path, home); strings.HasPrefix(t, "~/") {
		return `"$HOME"/` + shellQuote(strings.TrimPrefix(t, "~/"))
	}
	return shellQuote(path)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
