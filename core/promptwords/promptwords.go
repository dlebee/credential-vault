// Package promptwords makes words that someone else wrote safe to show in
// an approval prompt: a paired app's reason, a plugin's reason, a plugin's
// display name. The prompt's own sentence is written by the app; these
// words go inside it in quotes, and nothing in them may end the quote
// early, hide, or read as the app's own text.
package promptwords

import (
	"errors"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// ErrLetters refuses words with letters the prompt could not show
// plainly. A look-alike letter from another script could spell prompt
// text the phrase check would miss.
var ErrLetters = errors.New("only plain letters (a-z), digits and common punctuation can be used")

// quoteLike are characters that read as a quotation mark and are not in
// the Unicode initial- or final-quote categories.
var quoteLike = map[rune]bool{
	'"': true, '`': true, '\u00b4': true, '\u02b9': true, '\u02ba': true, '\u02bb': true, '\u02bc': true,
	'\u02bd': true, '\u02c8': true, '\u02ca': true, '\u02cb': true, '\u02dd': true, '\u02ee': true,
	'\u02f4': true, '\u02f5': true, '\u02f6': true, '\u05f3': true, '\u05f4': true, '\u201a': true,
	'\u201e': true, '\u2032': true, '\u2033': true, '\u2034': true, '\u2035': true, '\u2036': true,
	'\u2037': true, '\u2057': true, '\u275b': true, '\u275c': true, '\u275d': true, '\u275e': true,
	'\u275f': true, '\u2760': true, '\u276e': true, '\u276f': true, '\u2e42': true, '\u3003': true,
	'\u300c': true, '\u300d': true, '\u300e': true, '\u300f': true, '\u301d': true, '\u301e': true,
	'\u301f': true, '\ua78b': true, '\ua78c': true, '\ufe41': true, '\ufe42': true, '\ufe43': true,
	'\ufe44': true, '\uff02': true, '\uff07': true, '\uff40': true, '\uff62': true, '\uff63': true,
}

// fillers are code points that show as nothing but are not marks or
// format characters.
var fillers = map[rune]bool{'\u115f': true, '\u1160': true, '\u2800': true, '\u3164': true, '\uffa0': true}

// plainLatin are Latin letters with no decomposition that still read as
// themselves, and what the phrase check reads them as.
var plainLatin = map[rune]string{
	'ß': "ss", 'ẞ': "ss", 'æ': "ae", 'Æ': "ae", 'œ': "oe", 'Œ': "oe", 'ø': "o", 'Ø': "o",
	'đ': "d", 'Đ': "d", 'ð': "d", 'Ð': "d", 'ł': "l", 'Ł': "l", 'þ': "th", 'Þ': "th", 'ħ': "h", 'Ħ': "h",
}

// ASCII is what the phrase check reads a letter or digit as: itself in
// lower case for a-z and 0-9, the base letter of an accented Latin letter,
// and "" for anything else.
func ASCII(r rune) string {
	if r < utf8.RuneSelf {
		if r >= 'A' && r <= 'Z' {
			r += 'a' - 'A'
		}
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return string(r)
		}
		return ""
	}
	if s, ok := plainLatin[r]; ok {
		return s
	}
	if !unicode.Is(unicode.Latin, r) {
		return ""
	}
	var b strings.Builder
	for _, d := range norm.NFKD.String(string(r)) {
		switch {
		case unicode.In(d, unicode.Mn, unicode.Me, unicode.Mc):
		case d < utf8.RuneSelf && ASCII(d) != "":
			b.WriteString(ASCII(d))
		default:
			return ""
		}
	}
	return b.String()
}

// Clean makes someone's words safe to show inside quotes: one form for
// each character, nothing invisible, every kind of quotation mark a plain
// apostrophe, and only plain Latin letters. Words in another script are
// refused with ErrLetters, not changed. The result is one line of at most
// max characters; a longer one is cut at a word and ends in "…".
func Clean(s string, max int) (string, error) {
	return clean(s, max, true)
}

// Name is Clean for a display name, which is shown in quotes beside an id
// the app wrote itself: letters of another script are kept, since the id
// says what the thing is. Everything else is as in Clean.
func Name(s string, max int) string {
	out, _ := clean(s, max, false)
	return out
}

func clean(s string, max int, strict bool) (string, error) {
	var b strings.Builder
	for _, r := range norm.NFKC.String(s) {
		switch {
		case quoteLike[r], unicode.In(r, unicode.Pi, unicode.Pf):
			b.WriteRune('\'')
		case fillers[r], unicode.In(r, unicode.Mn, unicode.Me, unicode.Mc, unicode.Cf):
			// Shows as nothing: left out.
		case unicode.In(r, unicode.Cc, unicode.Co, unicode.Cs, unicode.Z), r == unicode.ReplacementChar:
			b.WriteRune(' ')
		case unicode.IsLetter(r), unicode.IsNumber(r):
			if strict && ASCII(r) == "" {
				return "", ErrLetters
			}
			b.WriteRune(r)
		case unicode.Is(unicode.Pd, r):
			b.WriteRune('-')
		case r > ' ' && r < 0x7f:
			b.WriteRune(r)
		default:
			// Other symbols and punctuation.
			b.WriteRune(' ')
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	// Two apostrophes side by side read as one double quote.
	for strings.Contains(out, "''") {
		out = strings.ReplaceAll(out, "''", "'")
	}
	out = strings.TrimLeft(out, ".,;:'- ")
	out = strings.TrimRight(out, ". ")
	if rs := []rune(out); max > 0 && len(rs) > max {
		cut := string(rs[:max-1])
		if i := strings.LastIndexByte(cut, ' '); i > max/2 {
			cut = cut[:i]
		}
		out = strings.TrimRight(cut, ".,;: ") + "…"
	}
	return out, nil
}

// forms are cleaned words as the phrase check reads them: spaced is
// lower-case a-z, 0-9 and ':' with single spaces, accents removed;
// squeezed is the same with only the letters and digits.
func forms(clean string) (spaced, squeezed string) {
	var sp, sq strings.Builder
	for _, r := range clean {
		a := ASCII(r)
		switch {
		case a != "":
			sp.WriteString(a)
			sq.WriteString(a)
		case r == ':':
			sp.WriteString(" : ")
		default:
			sp.WriteByte(' ')
		}
	}
	return strings.Join(strings.Fields(sp.String()), " "), sq.String()
}

// Has reports whether cleaned words contain phrase. Letter case, accents,
// punctuation and spacing do not hide a phrase.
func Has(clean, phrase string) bool {
	spaced, squeezed := forms(clean)
	sp, sq := forms(phrase)
	if sp == "" {
		return false
	}
	return strings.Contains(spaced, sp) || (len(sq) >= 3 && strings.Contains(squeezed, sq))
}

// promptPhrases are words of the approval dialog itself.
var promptPhrases = []string{"is trying to", "touch id", "credential-vault", "allow this"}

// PromptPhrase is the piece of cleaned words that reads like the approval
// prompt's own text, or "" when there is none.
func PromptPhrase(clean string) string {
	for _, bad := range promptPhrases {
		if Has(clean, bad) {
			return bad
		}
	}
	if spaced, _ := forms(clean); strings.Contains(spaced, "asked :") {
		return "asked:"
	}
	return ""
}

// Label is how a prompt names something that has a display name its
// author chose and an id the app checked: “Name” (id). The name is the
// author's words, so it is cleaned and quoted, and the id always follows.
// A name that is the id, or empty once cleaned, gives the id alone.
func Label(name, id string, max int) string {
	n := Name(name, max)
	switch {
	case n == "":
		return id
	case id == "":
		return "“" + n + "”"
	case strings.EqualFold(n, id):
		return n
	}
	return "“" + n + "” (" + id + ")"
}
