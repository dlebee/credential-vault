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
	// rcAnyBegin starts the first line of every block the app writes.
	rcAnyBegin = "# >>> credential-vault"
	// What the block's first line adds when the app had to do more than
	// append, so removing it can undo that too.
	rcMadeFile = " [new file]"
	rcMadeLine = " [new line]"
)

// rcBlock is one marked line the app adds to a file of the person's, their
// shell file for one, and takes out again, leaving the file exactly what it
// was.
type rcBlock struct {
	file  string // ~/.zshrc
	begin string // the marker, one per hookup
	line  string // what the block runs
	// ours is in the block when it belongs to this app's data folder.
	// Another copy of the app, with its own folder, may have a block too.
	ours string
	// top puts the block first in the file instead of last (~/.ssh/config,
	// where the first setting wins), and makes a new file private.
	top bool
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

// find finds the next block from at. start is -1 when there is none. end is
// past the block's own last line, or -1 when that line is missing: the first
// line of another block of the app's, or the end of the file, came first.
// What follows a block without its last line is never taken for part of it.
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
	for next := rcLineEnd(text, start); next < len(text); {
		stop := rcLineEnd(text, next)
		line := strings.TrimRight(text[next:stop], " \t\r\n")
		if strings.HasPrefix(line, rcAnyBegin) {
			return start, -1
		}
		if line == rcEnd {
			return start, stop
		}
		next = stop
	}
	return start, -1
}

// rcLineEnd is where the line after the one at i begins.
func rcLineEnd(text string, i int) int {
	if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
		return i + n + 1
	}
	return len(text)
}

// rcLine is a line without its line end.
func rcLine(line string) string {
	return strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
}

func (b rcBlock) add() error {
	if b.state() == "on" {
		return nil
	}
	raw, err := os.ReadFile(b.file)
	begin := b.begin
	if b.top && errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(filepath.Dir(b.file), 0o700); err != nil {
			return err
		}
		if _, err := os.Lstat(b.file); err != nil {
			begin += rcMadeFile // else a link that led nowhere: the person's
		}
		return writeNewPrivate(b.file, begin+"\n"+b.line+"\n"+rcEnd+"\n")
	}
	if b.top && err == nil {
		return writeThroughLink(b.file, begin+"\n"+b.line+"\n"+rcEnd+"\n"+string(raw))
	}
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

// remove takes our block out and leaves every other byte of the file. Of a
// block that lost its last line only what is surely the app's goes: its first
// line and, right after it, the very line this app writes. The error then
// says so. Lines that follow are the person's and stay.
func (b rcBlock) remove() error {
	raw, err := os.ReadFile(b.file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	text, madeFile, cut := string(raw), false, false
	for at := 0; ; {
		start, end := b.find(text, at)
		if start < 0 {
			break
		}
		second := rcLineEnd(text, start)
		first, whole := text[start:second], end >= 0
		if !whole {
			end = rcLineEnd(text, second)
			if rcLine(text[second:end]) != b.line {
				return fmt.Errorf("the block in %s was changed: remove its lines yourself", b.file)
			}
			cut = true
		} else if !strings.Contains(text[start:end], b.ours) {
			at = end
			continue
		}
		before, after := text[:start], text[end:]
		// The line break the app added goes too, unless something follows.
		if strings.HasSuffix(rcLine(first), rcMadeLine) && after == "" {
			if strings.HasSuffix(first, "\r\n") {
				before = strings.TrimSuffix(before, "\r\n")
			} else {
				before = strings.TrimSuffix(before, "\n")
			}
		}
		madeFile = madeFile || (whole && strings.HasSuffix(rcLine(first), rcMadeFile))
		text, at = before+after, len(before)
	}
	switch {
	case text == string(raw):
	case text == "" && madeFile:
		err = os.Remove(b.file)
	default:
		err = writeThroughLink(b.file, text)
	}
	if err == nil && cut {
		err = fmt.Errorf("the block in %s had lost its last line: only its first two lines were taken out. If more of it is left, remove its lines yourself", b.file)
	}
	return err
}

// writeThroughLink replaces path's text. A link (a dotfiles repository)
// stays a link: the file it leads to is written. A file the person made
// read-only is left as it is.
func writeThroughLink(path, text string) error {
	real := path
	if r, err := filepath.EvalSymlinks(path); err == nil {
		real = r
	}
	if f, err := os.OpenFile(real, os.O_WRONLY, 0); err == nil {
		_ = f.Close()
	} else if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("%s is read-only, so it was left as it is. Allow writing to it, then try again", path)
	}
	return writeKeepingMode(real, text)
}

// writeNewPrivate makes a file only the person can open. It goes through a
// link that leads nowhere yet.
func writeNewPrivate(path, text string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE, 0o600)
	if err != nil {
		return err
	}
	if err = ownerOnly(path); err == nil {
		_, err = f.WriteString(text)
	}
	return errors.Join(err, f.Close())
}
