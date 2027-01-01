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
// Each vault has its own switch. The link and the block come with the first
// vault that is on and go with the last. Whether one is on is the app's own
// record (switches.go), never the block: any program can write a block. A
// block of ours without a record is a leftover and is taken out.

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
		if e.switchOn(azPlugin, vault) {
			_ = a.relink()      // the app may have moved
			_ = a.block().add() // or the block was taken out by hand
		} else {
			e.azLeftoverOff(vault, plugin, a)
		}
	case "on":
		was := e.switchOn(azPlugin, vault)
		if !was {
			// The prompt is not held under the lock: another vault's tab
			// may read its switch meanwhile.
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
		if !was {
			if err := e.switchSet(azPlugin, vault, true); err != nil {
				if len(e.switchRecords(azPlugin)) == 0 {
					_ = a.off()
				}
				return fail(fmt.Errorf("az in Terminal was not switched on: %w", err))
			}
			e.azServeAgain(vault)
		}
		e.auditHookup(vault, plugin, op, a.profile)
	case "off":
		// The record goes first: the switch is off even when the block
		// cannot be taken out.
		was := e.switchOn(azPlugin, vault)
		if err := e.switchSet(azPlugin, vault, false); err != nil {
			return fail(err)
		}
		e.azStopServing(vault)
		e.auditHookup(vault, plugin, op, a.profile)
		err := os.RemoveAll(filepath.Join(a.config, vault))
		if len(e.switchVaults(azPlugin)) == 0 {
			err = errors.Join(err, a.off())
		}
		if err != nil {
			if r, ok := e.azRunOf(vault); was && ok {
				// After an error the plugin stops there, so it is told.
				e.azBringInLine(r, true)
			}
			return fail(err)
		}
	default:
		return marshalResp(req.ID, nil, protocol.CodeInvalidParams, "op must be get, on or off")
	}
	state := "off"
	if e.switchOn(azPlugin, vault) {
		state = "on"
	}
	return marshalResp(req.ID, map[string]any{"state": state, "perVault": true, "file": tildePath(a.profile, home)}, 0, "")
}

// azLeftoverOff takes out a block of ours that no record stands behind:
// one left by a version that kept no record, or written by another
// program. The caller holds azMu.
func (e *Engine) azLeftoverOff(vault, plugin string, a azHookup) {
	if !e.canCheck() || !e.switchesMoved(azPlugin) || len(e.switchRecords(azPlugin)) > 0 {
		return
	}
	if a.state() == "on" && a.off() == nil {
		e.auditHookup(vault, plugin, "off", a.profile)
	}
}

// azHookupDrop takes back the switch of a vault that Azure CLI left, and az's
// own folder for it. With the last vault nothing of it stays in ~/.zshrc.
func (e *Engine) azHookupDrop(vault string) error {
	azMu.Lock()
	defer azMu.Unlock()
	err := errors.Join(e.switchSet(azPlugin, vault, false), os.RemoveAll(filepath.Join(e.root, "az-mac", vault)))
	last := len(e.vaultsWith(azPlugin, vault)) == 0
	if !last && len(e.switchVaults(azPlugin)) > 0 {
		return err
	}
	home, homeErr := e.hookupHome()
	if homeErr != nil {
		return errors.Join(err, homeErr)
	}
	a := e.azHookupFor(home)
	if last {
		err = errors.Join(err, e.switchOffOthers(azPlugin, ""), e.removeSealed(azLegacyFile))
	}
	if _, none := os.Lstat(a.link); none != nil && a.state() == "off" {
		return errors.Join(err, os.RemoveAll(a.config))
	}
	if off := a.off(); off != nil {
		return errors.Join(err, off)
	}
	e.auditHookup(vault, azPlugin, "off", a.profile)
	return err
}

// shellPath is path for a line of the shell file, through $HOME when it can.
func shellPath(path, home string) string {
	if t := tildePath(path, home); strings.HasPrefix(t, "~/") {
		return `"$HOME"/` + shellQuote(strings.TrimPrefix(t, "~/"))
	}
	return shellQuote(path)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
