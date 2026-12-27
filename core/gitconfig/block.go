package gitconfig

import (
	"errors"
	"strings"
)

// ErrOpenBlock means a block's first line has no last line after it.
var ErrOpenBlock = errors.New("gitconfig: the block has no end line")

// RemoveBlock returns text without every block: the lines from a begin
// line through the next end line. Lines outside a block are kept byte for
// byte.
//
// A line is a begin or end line when it is that text with nothing but
// spaces and tabs before or after it (a person, or an editor, may have
// indented it or left spaces at its end). HasBlock reads lines the same
// way, so what it reports can always be removed.
//
// A begin line with no end line after it returns ErrOpenBlock and no
// text. Without the end line there is no telling which of the lines that
// follow are the person's own, so nothing may be removed.
func RemoveBlock(text, begin, end string) (string, error) {
	var out strings.Builder
	in := false
	for _, l := range strings.SplitAfter(text, "\n") {
		t := markerLine(l)
		switch {
		case !in && t == begin:
			in = true
		case in && t == end:
			in = false
		case !in:
			out.WriteString(l)
		}
	}
	if in {
		return "", ErrOpenBlock
	}
	return out.String(), nil
}

// HasBlock reports whether text has a begin line, as RemoveBlock reads
// lines.
func HasBlock(text, begin string) bool {
	for _, l := range strings.Split(text, "\n") {
		if markerLine(l) == begin {
			return true
		}
	}
	return false
}

// markerLine is l without its line break and the spaces and tabs around it.
func markerLine(l string) string {
	return strings.Trim(l, " \t\r\n")
}
