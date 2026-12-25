//go:build !windows

package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	rcEnd = "# <<< credential-vault"
	// What the block's first line adds when the app had to do more than
	// append, so removing it can undo that too.
	rcMadeFile = " [new file]"
	rcMadeLine = " [new line]"
)

// rcBlock is one marked line the app adds at the end of the person's shell
// file and takes out again, leaving the file exactly what it was.
type rcBlock struct {
	file  string // ~/.zshrc
	begin string // the marker, one per hookup
	line  string // what the block runs
	// ours is in the block when it belongs to this app's data folder.
	// Another copy of the app, with its own folder, may have a block too.
	ours string
}

// state is on when our block is in the person's file, else off.
func (b rcBlock) state() string {
	raw, err := os.ReadFile(b.file)
	if err != nil {
		return "off"
	}
	text := string(raw)
	for at := 0; ; {
		start, end := b.find(text, at)
		if start < 0 {
			return "off"
		}
		if end > 0 && strings.Contains(text[start:end], b.ours) {
			return "on"
		}
		at = max(end, start+len(b.begin))
	}
}

// find finds the next block from at. start is -1 when there is none; end is
// -1 when its last line is missing.
func (b rcBlock) find(text string, at int) (start, end int) {
	for {
		i := strings.Index(text[at:], b.begin)
		if i < 0 {
			return -1, -1
		}
		start = at + i
		if start == 0 || text[start-1] == '\n' {
			break
		}
		at = start + len(b.begin)
	}
	size := strings.Index(text[start:], "\n"+rcEnd)
	if size < 0 {
		return start, -1
	}
	end = start + size + len("\n"+rcEnd)
	if end < len(text) && text[end] == '\n' {
		end++
	}
	return start, end
}

func (b rcBlock) add() error {
	if b.state() == "on" {
		return nil
	}
	raw, err := os.ReadFile(b.file)
	begin := b.begin
	switch {
	case errors.Is(err, os.ErrNotExist):
		begin += rcMadeFile
	case err != nil:
		return err
	case len(raw) > 0 && raw[len(raw)-1] != '\n':
		begin += rcMadeLine
		raw = append(raw, '\n')
	}
	return writeThroughLink(b.file, string(raw)+begin+"\n"+b.line+"\n"+rcEnd+"\n")
}

func (b rcBlock) remove() error {
	raw, err := os.ReadFile(b.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	text, madeFile := string(raw), false
	for at := 0; ; {
		start, end := b.find(text, at)
		if start < 0 {
			break
		}
		if end < 0 {
			return fmt.Errorf("the block in %s was changed: remove its lines yourself", b.file)
		}
		if !strings.Contains(text[start:end], b.ours) {
			at = end
			continue
		}
		first, _, _ := strings.Cut(text[start:], "\n")
		before, after := text[:start], text[end:]
		// The line break the app added goes too, unless something follows.
		if strings.HasSuffix(first, rcMadeLine) && after == "" {
			before = strings.TrimSuffix(before, "\n")
		}
		madeFile = madeFile || strings.HasSuffix(first, rcMadeFile)
		text, at = before+after, len(before)
	}
	if text == string(raw) {
		return nil
	}
	if text == "" && madeFile {
		return os.Remove(b.file)
	}
	return writeThroughLink(b.file, text)
}

// writeThroughLink replaces path's text. A link (a dotfiles repository)
// stays a link: the file it leads to is written.
func writeThroughLink(path, text string) error {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	return writeKeepingMode(path, text)
}

// shellPath is path for a line of the shell file, through $HOME when it can.
func shellPath(path, home string) string {
	if t := tildePath(path, home); strings.HasPrefix(t, "~/") {
		return `"$HOME"/` + shellQuote(strings.TrimPrefix(t, "~/"))
	}
	return shellQuote(path)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
