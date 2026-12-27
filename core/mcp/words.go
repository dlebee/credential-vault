package mcp

import (
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

const (
	helperName    = "credential-vault"
	reasonMaxRune = 100
	nameMaxRune   = 32
)

// dialogText is the Touch ID dialog as macOS composes it from a reason.
func dialogText(localizedReason string) string {
	return fmt.Sprintf("%s is trying to %s.\nApprove to allow this.", helperName, localizedReason)
}

// unlockReason is the Touch ID sentence for an unlock a paired app asked
// for. The app name comes from the pairing record, never from the request.
//
//	unlock vault “dev” for 15 minutes because Claude Desktop asked: “run kubectl get pods”
func unlockReason(app, vault, dur, why string) string {
	r := fmt.Sprintf("unlock vault “%s” for %s because %s asked", vault, dur, app)
	if why != "" {
		r += ": “" + why + "”"
	}
	return r
}

// extendReason is the approval sentence for more time on an open vault.
// The time counts from the approval; it is not added to what is left.
//
//	keep vault “dev” open for 5 minutes from now because Claude Desktop asked: “push the branch”
func extendReason(app, vault, dur, why string) string {
	r := fmt.Sprintf("keep vault “%s” open for %s from now because %s asked", vault, dur, app)
	if why != "" {
		r += ": “" + why + "”"
	}
	return r
}

// timeLeft is d to the second, rounded down: "4 minutes 10 seconds".
func timeLeft(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	unit := func(n int, name string) string {
		if n == 1 {
			return "1 " + name
		}
		return fmt.Sprintf("%d %ss", n, name)
	}
	var parts []string
	if h := int(d / time.Hour); h > 0 {
		parts = append(parts, unit(h, "hour"))
	}
	if m := int(d % time.Hour / time.Minute); m > 0 {
		parts = append(parts, unit(m, "minute"))
	}
	if s := int(d % time.Minute / time.Second); s > 0 || len(parts) == 0 {
		parts = append(parts, unit(s, "second"))
	}
	return strings.Join(parts, " ")
}

func pairReason(name string) string {
	return "pair " + name + " with credential-vault"
}

func revealReason(name string) string {
	return "show the pairing code for " + name
}

func enableReason() string {
	return "turn MCP on"
}

// errReasonLetters refuses a reason with letters the prompt could not show
// plainly. A look-alike letter from another script could spell prompt text
// the phrase check would miss.
var errReasonLetters = errors.New("the reason can only use plain letters (a-z), digits and common punctuation: say what you will do, e.g. \"run kubectl get pods\"")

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

// asciiOf is what the phrase check reads a letter or digit as: itself in
// lower case for a-z and 0-9, the base letter of an accented Latin letter,
// and "" for anything else.
func asciiOf(r rune) string {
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
		case d < utf8.RuneSelf && asciiOf(d) != "":
			b.WriteString(asciiOf(d))
		default:
			return ""
		}
	}
	return b.String()
}

// cleanReason makes a client's words safe to show inside quotes: one
// form for each character, nothing invisible, every kind of quotation
// mark a plain apostrophe, and only plain Latin letters. Words in another
// script are refused, not changed.
func cleanReason(s string) (string, error) {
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
			if asciiOf(r) == "" {
				return "", errReasonLetters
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
	if rs := []rune(out); len(rs) > reasonMaxRune {
		cut := string(rs[:reasonMaxRune-1])
		if i := strings.LastIndexByte(cut, ' '); i > reasonMaxRune/2 {
			cut = cut[:i]
		}
		out = strings.TrimRight(cut, ".,;: ") + "…"
	}
	return out, nil
}

var reservedNames = []string{"you", "credential-vault", "the credential-vault app", "macos", "system", "apple", "touch id", "administrator"}

// cleanAppName checks the display name the user types when pairing.
func cleanAppName(s string) (string, error) {
	n := strings.Join(strings.Fields(s), " ")
	if n == "" || len([]rune(n)) > nameMaxRune {
		return "", fmt.Errorf("mcp: an app name is 1 to %d characters", nameMaxRune)
	}
	for _, r := range n {
		if !(r < 128 && (unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" .-_()+", r))) {
			return "", fmt.Errorf("mcp: an app name is ASCII letters, digits, spaces and . - _ ( ) + only")
		}
	}
	for _, x := range reservedNames {
		if strings.EqualFold(n, x) {
			return "", fmt.Errorf("mcp: %q is reserved", n)
		}
	}
	return n, nil
}

func nameKey(n string) string { return strings.ToLower(strings.Join(strings.Fields(n), " ")) }

// cleanClientInfo is what an app calls itself, made safe to show and to
// record. Letters cleanReason refuses are left out.
func cleanClientInfo(s string) string {
	out, err := cleanReason(s)
	if err != nil {
		plain := strings.Map(func(r rune) rune {
			if r >= ' ' && r < 0x7f {
				return r
			}
			return ' '
		}, s)
		out, _ = cleanReason(plain)
	}
	return out
}

// reasonForms are a cleaned reason as the phrase check reads it: spaced
// is lower-case a-z, 0-9 and ':' with single spaces, accents removed;
// squeezed is the same with only the letters and digits.
func reasonForms(clean string) (spaced, squeezed string) {
	var sp, sq strings.Builder
	for _, r := range clean {
		a := asciiOf(r)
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

// reasonProblem refuses a reason that reads like prompt text. Letter
// case, accents, punctuation and spacing do not hide a phrase.
func reasonProblem(clean string, others []string) string {
	spaced, squeezed := reasonForms(clean)
	has := func(phrase string) bool {
		sp, sq := reasonForms(phrase)
		if sp == "" {
			return false
		}
		return strings.Contains(spaced, sp) || (len(sq) >= 3 && strings.Contains(squeezed, sq))
	}
	for _, bad := range []string{"is trying to", "touch id", "credential-vault", "allow this"} {
		if has(bad) {
			return fmt.Sprintf("the reason can't contain %q: say what you will do, e.g. \"run kubectl get pods\"", bad)
		}
	}
	if strings.Contains(spaced, "asked :") {
		return fmt.Sprintf("the reason can't contain %q: say what you will do, e.g. \"run kubectl get pods\"", "asked:")
	}
	for _, n := range others {
		if n != "" && has(n) {
			return fmt.Sprintf("the reason can't name another paired app (%q)", n)
		}
	}
	return ""
}

// slug is an app name as a file name: "Claude Desktop" → "claude-desktop".
func slug(n string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(n) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			dash = false
		} else if !dash && b.Len() > 0 {
			b.WriteByte('-')
			dash = true
		}
	}
	s := strings.TrimRight(b.String(), "-")
	if s == "" {
		s = "client"
	}
	return s
}

func humanDuration(d time.Duration) string {
	if d <= 0 {
		return "0 minutes"
	}
	if d%time.Hour == 0 {
		h := int(d / time.Hour)
		if h == 1 {
			return "1 hour"
		}
		return fmt.Sprintf("%d hours", h)
	}
	m := int(d / time.Minute)
	if m <= 1 && d < 2*time.Minute {
		return "1 minute"
	}
	if m < 1 {
		m = 1
	}
	return fmt.Sprintf("%d minutes", m)
}

func ago(now, t time.Time) string {
	if t.IsZero() {
		return ""
	}
	d := now.Sub(t)
	switch {
	case d < time.Minute:
		return "just now"
	case d < 2*time.Minute:
		return "1 minute ago"
	case d < time.Hour:
		return fmt.Sprintf("%d minutes ago", int(d.Minutes()))
	case d < 2*time.Hour:
		return "1 hour ago"
	case d < 48*time.Hour:
		return fmt.Sprintf("%d hours ago", int(d.Hours()))
	}
	return fmt.Sprintf("%d days ago", int(d.Hours()/24))
}
