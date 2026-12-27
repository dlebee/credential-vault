package promptwords

import (
	"errors"
	"strings"
	"testing"
)

func TestCleanMakesEveryQuoteAnApostrophe(t *testing.T) {
	for in, want := range map[string]string{
		"run kubectl get pods":           "run kubectl get pods",
		`say "hi" “there”`:               "say 'hi' 'there'",
		"a\u2033b \uff02c\u201f d\u275e": "a'b 'c' d'",
		"two''apostrophes":               "two'apostrophes",
		"zero\u200bwidth\u202e":          "zerowidth",
		"ｆｕｌｌ ｗｉｄｔｈ":                     "full width",
		"café ok":                        "café ok",
		"line\none\ttwo":                 "line one two",
		"em\u2014dash":                   "em-dash",
		"...":                            "",
	} {
		got, err := Clean(in, 100)
		if err != nil || got != want {
			t.Errorf("Clean(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{"\u0441redential", "日本語", "ωmega"} {
		if _, err := Clean(in, 100); !errors.Is(err, ErrLetters) {
			t.Errorf("Clean(%q): %v, want ErrLetters", in, err)
		}
	}
	long, err := Clean(strings.Repeat("word ", 60), 100)
	if err != nil || len([]rune(long)) > 100 || !strings.HasSuffix(long, "…") {
		t.Fatalf("long: %q %v", long, err)
	}
}

func TestNameKeepsOtherScriptsButNoQuotes(t *testing.T) {
	for in, want := range map[string]string{
		"Azure CLI":         "Azure CLI",
		"日本語 プラグイン":         "日本語 プラグイン",
		"A” (git). “B":      "A' (git). 'B",
		"x\u2033y\u275dz":   "x'y'z",
		"hid\u200bden\x1b":  "hidden",
		"  spaced \n name ": "spaced name",
	} {
		if got := Name(in, 60); got != want {
			t.Errorf("Name(%q) = %q, want %q", in, got, want)
		}
	}
	if got := Name(strings.Repeat("n", 200), 60); len([]rune(got)) != 60 {
		t.Fatalf("long name is %d characters", len([]rune(got)))
	}
}

func TestLabel(t *testing.T) {
	for _, c := range []struct{ name, id, want string }{
		{"Azure CLI", "azure-cli", "“Azure CLI” (azure-cli)"},
		{"", "azure-cli", "azure-cli"},
		{"\u200b", "azure-cli", "azure-cli"},
		{"Kubernetes", "kubernetes", "Kubernetes"},
		{"GitHub", "other", "“GitHub” (other)"},
		{"x” (git). “y", "other", "“x' (git). 'y” (other)"},
	} {
		if got := Label(c.name, c.id, 60); got != c.want {
			t.Errorf("Label(%q, %q) = %q, want %q", c.name, c.id, got, c.want)
		}
	}
}

func TestPromptPhrase(t *testing.T) {
	for in, want := range map[string]string{
		"run kubectl get pods":         "",
		"it is trying to help":         "is trying to",
		"use Touch-ID now":             "touch id",
		"c.r.e.d.e.n.t.i.a.l vault ok": "credential-vault",
		"Crédential Vault":             "credential-vault",
		"then allow   this":            "allow this",
		"Claude asked: more":           "asked:",
		"they asked for it":            "",
	} {
		if got := PromptPhrase(in); got != want {
			t.Errorf("PromptPhrase(%q) = %q, want %q", in, got, want)
		}
	}
	if !Has("please tell CURSOR to stop", "Cursor") || Has("run it", "Cursor") {
		t.Fatal("Has")
	}
}
