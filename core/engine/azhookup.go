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

// azHookupFile is what the switch edits, as the approval names it.
const azHookupFile = "~/.zshrc"

const (
	azHookupBegin = "# >>> credential-vault: az through your open vault (the app adds and removes this block)"
	azHookupEnd   = "# <<< credential-vault"
	// What the block's first line adds when the app had to do more than
	// append, so off can undo that too.
	azHookupMadeFile = " [new file]"
	azHookupMadeLine = " [new line]"
)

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
	dir := filepath.Dir(a.link)
	if t := tildePath(dir, a.home); strings.HasPrefix(t, "~/") {
		return `"$HOME"/` + shellQuote(strings.TrimPrefix(t, "~/"))
	}
	return shellQuote(dir)
}

// ours reports whether a block belongs to this app's data folder. Another
// copy of the app, with its own folder, may have a block of its own.
func (a azHookup) ours(block string) bool { return strings.Contains(block, a.pathDir()+":") }

// state is on when our block is in the person's file, else off.
func (a azHookup) state() string {
	raw, err := os.ReadFile(a.profile)
	if err != nil {
		return "off"
	}
	text := string(raw)
	for at := 0; ; {
		start, end := azBlock(text, at)
		if start < 0 {
			return "off"
		}
		if end > 0 && a.ours(text[start:end]) {
			return "on"
		}
		at = max(end, start+len(azHookupBegin))
	}
}

// azBlock finds the next block from at. start is -1 when there is none; end
// is -1 when its last line is missing.
func azBlock(text string, at int) (start, end int) {
	for {
		i := strings.Index(text[at:], azHookupBegin)
		if i < 0 {
			return -1, -1
		}
		start = at + i
		if start == 0 || text[start-1] == '\n' {
			break
		}
		at = start + len(azHookupBegin)
	}
	size := strings.Index(text[start:], "\n"+azHookupEnd)
	if size < 0 {
		return start, -1
	}
	end = start + size + len("\n"+azHookupEnd)
	if end < len(text) && text[end] == '\n' {
		end++
	}
	return start, end
}

func (a azHookup) on() error {
	if err := a.relink(); err != nil {
		return err
	}
	if a.state() == "on" {
		return nil
	}
	raw, err := os.ReadFile(a.profile)
	begin := azHookupBegin
	switch {
	case errors.Is(err, os.ErrNotExist):
		begin += azHookupMadeFile
	case err != nil:
		return err
	case len(raw) > 0 && raw[len(raw)-1] != '\n':
		begin += azHookupMadeLine
		raw = append(raw, '\n')
	}
	line := "export PATH=" + a.pathDir() + `:"$PATH"`
	return writeThroughLink(a.profile, string(raw)+begin+"\n"+line+"\n"+azHookupEnd+"\n")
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
	raw, err := os.ReadFile(a.profile)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	text, madeFile := string(raw), false
	for at := 0; ; {
		start, end := azBlock(text, at)
		if start < 0 {
			break
		}
		if end < 0 {
			return fmt.Errorf("the block in %s was changed: remove its lines yourself", a.profile)
		}
		if !a.ours(text[start:end]) {
			at = end
			continue
		}
		first, _, _ := strings.Cut(text[start:], "\n")
		before, after := text[:start], text[end:]
		// The line break the app added goes too, unless something follows.
		if strings.HasSuffix(first, azHookupMadeLine) && after == "" {
			before = strings.TrimSuffix(before, "\n")
		}
		madeFile = madeFile || strings.HasSuffix(first, azHookupMadeFile)
		text, at = before+after, len(before)
	}
	if text == string(raw) {
		return nil
	}
	if text == "" && madeFile {
		return os.Remove(a.profile)
	}
	return writeThroughLink(a.profile, text)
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

// writeThroughLink replaces path's text. A link (a dotfiles repository)
// stays a link: the file it leads to is written.
func writeThroughLink(path, text string) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return writeKeepingMode(path, text)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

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
