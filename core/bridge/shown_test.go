package bridge

import (
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// A name the page lists shows what is in it: nothing invisible, nothing
// that reorders the line, no line break, and no end out of sight.
func TestShownTextWritesOutWhatWouldNotShow(t *testing.T) {
	for name, c := range map[string]struct{ in, want string }{
		"plain":                {"kube/config", "kube/config"},
		"a dot file":           {".kube/{{vault}}.conf", ".kube/{{vault}}.conf"},
		"a url":                {"https://example.com/v1.0.0/tool?arch=arm64&x=%20", "https://example.com/v1.0.0/tool?arch=arm64&x=%20"},
		"another script":       {"настройки-設定", "настройки-設定"},
		"a space":              {"my file", "my file"},
		"right-to-left":        {"conf\u202egnp.exe", "conf<U+202E>gnp.exe"},
		"an isolate":           {"a\u2066b\u2069", "a<U+2066>b<U+2069>"},
		"zero width":           {"con\u200bfig\u200d\ufeff", "con<U+200B>fig<U+200D><U+FEFF>"},
		"a blank look-alike":   {"a\u2800b\u3164", "a<U+2800>b<U+3164>"},
		"an unusual space":     {"a\u00a0b\u3000c", "a<U+00A0>b<U+3000>c"},
		"control characters":   {"a\x1b[2Kb\tc\x7f", "a<U+001B>[2Kb<U+0009>c<U+007F>"},
		"line breaks":          {"a\nb\u2028c\u2029d\u0085", "a<U+000A>b<U+2028>c<U+2029>d<U+0085>"},
		"a variation selector": {"a\ufe0fb\U000e0101", "a<U+FE0F>b<U+E0101>"},
		"a tag character":      {"a\U000e0041", "a<U+E0041>"},
		"private use":          {"a\ue000", "a<U+E000>"},
		"not text":             {"a\xffb", "a\ufffdb"},
		"empty":                {"", ""},
	} {
		if got := shownText(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
}

func TestShownTextCutsALongValue(t *testing.T) {
	exact := strings.Repeat("é", shownMax)
	if got := shownText(exact); got != exact {
		t.Fatalf("a value of %d characters was changed: %q", shownMax, got)
	}
	got := shownText(exact + "x")
	if n := utf8.RuneCountInString(got); n != shownMax || !strings.HasSuffix(got, "é…") {
		t.Fatalf("%d characters: %q", n, got)
	}
	// What is written out counts as the one character it stands for.
	got = shownText(strings.Repeat("\u202e", shownMax+50))
	if n := strings.Count(got, "<U+202E>"); n != shownMax-1 || !strings.HasSuffix(got, "…") {
		t.Fatalf("%d written out: %q", n, got)
	}
}

// Whatever a name holds, what is shown has only characters that show.
func TestShownTextNeverHidesACharacter(t *testing.T) {
	var all strings.Builder
	for r := rune(0); r <= unicode.MaxRune; r++ {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp, unicode.Zs) || hidden(r) {
			all.Reset()
			all.WriteRune(r)
			got := shownText("a" + all.String() + "b")
			if r == ' ' {
				continue
			}
			if !strings.HasPrefix(got, "a<U+") || !strings.HasSuffix(got, ">b") {
				t.Fatalf("U+%04X is shown as %q", r, got)
			}
		}
	}
}
