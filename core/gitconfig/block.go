package gitconfig

import (
	"errors"
	"strings"
)

// ErrOpenBlock means a block's first line has no last line after it.
var ErrOpenBlock = errors.New("gitconfig: the block has no end line")

// RemoveBlock returns text without every block: the lines from one that
// is exactly begin through the next one that is exactly end. Lines
// outside a block are kept byte for byte.
//
// A begin line with no end line after it returns ErrOpenBlock and no
// text. Without the end line there is no telling which of the lines that
// follow are the person's own, so nothing may be removed.
func RemoveBlock(text, begin, end string) (string, error) {
	var out strings.Builder
	in := false
	for _, l := range strings.SplitAfter(text, "\n") {
		t := strings.TrimRight(l, "\r\n")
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
