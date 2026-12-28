package bridge

import (
	"fmt"
	"strings"
	"unicode"
)

// shownMax is the most characters of one name the page lists.
const shownMax = 200

// hidden are code points that show as nothing, or change how the text
// around them shows, and are not format characters: blank fillers, the
// combining grapheme joiner and the variation selectors.
func hidden(r rune) bool {
	switch {
	case r == '\u034f', r == '\u115f', r == '\u1160', r == '\u2800', r == '\u3164', r == '\uffa0':
		return true
	case r >= '\u180b' && r <= '\u180f', r >= '\ufe00' && r <= '\ufe0f', r >= 0xe0100 && r <= 0xe01ef:
		return true
	}
	return false
}

// shownText makes a name a plugin's author chose (a file, a tool, an
// address) safe to list on a page. Nothing in it can hide, reorder or
// pass for other text: control characters, direction overrides and
// isolates, zero-width and other invisible characters, line breaks and
// unusual spaces are written out as <U+202E>. A value longer than
// shownMax characters is cut and ends in "…". Letters, digits and
// punctuation of any script are kept as they are: a file name is not
// changed into another one.
func shownText(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n == shownMax-1 && len([]rune(s)) > shownMax {
			b.WriteRune('…')
			break
		}
		n++
		if r == ' ' || (unicode.IsGraphic(r) && !unicode.Is(unicode.Zs, r) && !hidden(r)) {
			b.WriteRune(r)
			continue
		}
		fmt.Fprintf(&b, "<U+%04X>", r)
	}
	return b.String()
}

// shownList is shownText of each name. It is never nil.
func shownList(names []string) []string {
	out := make([]string, 0, len(names))
	for _, name := range names {
		out = append(out, shownText(name))
	}
	return out
}
