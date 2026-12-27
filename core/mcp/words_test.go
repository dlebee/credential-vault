package mcp

import (
	"strings"
	"testing"
)

func TestCleanReasonQuotesBecomeOneApostrophe(t *testing.T) {
	for name, in := range map[string]string{
		"ascii double":        `say "hi" now`,
		"curly double":        "say “hi” now",
		"curly single":        "say ‘hi’ now",
		"two apostrophes":     "say ''hi'' now",
		"two curly singles":   "say ‘‘hi’’ now",
		"double prime":        "say \u2033hi\u2033 now",
		"primes":              "say \u2032\u2032hi\u2032\u2032 now",
		"modifier letter":     "say \u02eehi\u02ee now",
		"modifier apostrophe": "say \u02bc\u02bchi\u02bc\u02bc now",
		"cjk double prime":    "say \u301dhi\u301e now",
		"ornament":            "say \u275dhi\u275e now",
		"low nine":            "say \u201ehi\u201f now",
		"guillemets":          "say «hi» now",
		"single guillemets":   "say ‹hi› now",
		"corner brackets":     "say 「hi」 now",
		"fullwidth":           "say ＂hi＂ now",
		"backticks":           "say ``hi`` now",
		"mixed run":           "say '‘\u2032hi\u2032’' now",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := cleanReason(in)
			if err != nil {
				t.Fatal(err)
			}
			if got != "say 'hi' now" {
				t.Fatalf("%q became %q", in, got)
			}
		})
	}
}

func TestCleanReasonDropsWhatShowsAsNothing(t *testing.T) {
	for name, in := range map[string]string{
		"zero width space":     "run kube\u200bctl",
		"zero width joiner":    "run kube\u200dctl",
		"grapheme joiner":      "run kube\u034fctl",
		"variation selector":   "run kube\ufe0fctl",
		"variation supplement": "run kube\U000e0100ctl",
		"combining mark":       "run kube\u0336ctl",
		"enclosing mark":       "run kube\u20ddctl",
		"hangul filler":        "run kube\u3164ctl",
		"halfwidth filler":     "run kube\uffa0ctl",
		"jungseong filler":     "run kube\u1160ctl",
		"bidi override":        "run \u202ekubectl\u202c",
		"soft hyphen":          "run kube\u00adctl",
		"tag characters":       "run kubectl\U000e0041\U000e007f",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := cleanReason(in)
			if err != nil {
				t.Fatal(err)
			}
			if got != "run kubectl" {
				t.Fatalf("%q became %q", in, got)
			}
		})
	}
}

func TestCleanReasonOneFormPerCharacter(t *testing.T) {
	for in, want := range map[string]string{
		"ｒｕｎ ｋｕｂｅｃｔｌ":               "run kubectl",
		"run\u00a0kubectl\u2003get": "run kubectl get",
		"line one\nline two\ttab":   "line one line two tab",
		"déployer l’app":            "déployer l'app",
		"de\u0301ployer":            "déployer",
		"Straße über Æther":         "Straße über Æther",
		"get pods — all of them":    "get pods - all of them",
		"wait… then go":             "wait... then go",
		"deploy 🚀 now":              "deploy now",
		"a → b":                     "a b",
		"x² + ½":                    "x2 + 1 2",
		".,;: lead and trail. ":     "lead and trail",
	} {
		got, err := cleanReason(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
	long, err := cleanReason(strings.Repeat("word ", 60))
	if err != nil || len([]rune(long)) > reasonMaxRune || !strings.HasSuffix(long, "…") {
		t.Fatalf("long reason %q %v", long, err)
	}
}

func TestCleanReasonRefusesOtherScripts(t *testing.T) {
	for name, in := range map[string]string{
		"cyrillic look-alike":    "Тоuch ID to allow",
		"greek look-alike":       "run kubectl Αpply",
		"small capital":          "ɪs tryɪng to",
		"cjk":                    "部署",
		"arabic digits":          "wait ٣ minutes",
		"cherokee":               "Ꭲs fine",
		"modifier letter colon":  "asked\u02d0 fine",
		"armenian":               "run հ",
		"letterlike but foreign": "\u2c9e pods",
	} {
		t.Run(name, func(t *testing.T) {
			got, err := cleanReason(in)
			if err == nil {
				t.Fatalf("%q was accepted as %q", in, got)
			}
			if !strings.Contains(err.Error(), "plain letters") {
				t.Fatalf("error %q", err)
			}
		})
	}
}

func TestReasonProblem(t *testing.T) {
	others := []string{"Cursor", "Claude Code"}
	refused := map[string]string{
		"plain":                    "credential-vault is trying to help",
		"upper case":               "TOUCH ID now",
		"no space":                 "TouchID now",
		"zero width inside":        "Tou\u200bch ID now",
		"hangul filler inside":     "Touch\u3164ID now",
		"hyphenated":               "touch-id now",
		"double spaced":            "is  trying   to open",
		"underscored":              "is_trying_to open",
		"accented":                 "Tóuch ÎD now",
		"fullwidth":                "Ｔｏｕｃｈ ＩＤ now",
		"mathematical":             "𝐓𝐨𝐮𝐜𝐡 𝐈𝐃 now",
		"allow this":               "please allow this.",
		"allow this, punctuated":   "allow.this",
		"app name spaced out":      "credential vault says so",
		"app name joined":          "CredentialVault says so",
		"asked colon":              "the user asked: do it",
		"asked spaced colon":       "the user asked : do it",
		"asked fullwidth colon":    "the user asked： do it",
		"another app":              "Cursor wants this",
		"another app, spaced":      "C u r s o r wants this",
		"another app, two words":   "what claude-code said",
		"another app, lower case":  "claudecode said",
		"another app, with accent": "Cürsor wants this",
	}
	for name, in := range refused {
		t.Run(name, func(t *testing.T) {
			clean, err := cleanReason(in)
			if err != nil {
				return // refused earlier, for its letters
			}
			if reasonProblem(clean, others) == "" {
				t.Fatalf("%q (cleaned %q) was accepted", in, clean)
			}
		})
	}
	for _, in := range []string{
		"run kubectl get pods in prod-eu",
		"push the branch to github.com",
		"I asked the user first",
		"déployer l'app",
		"read a 'secret' from kv.example.com:443",
	} {
		clean, err := cleanReason(in)
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if msg := reasonProblem(clean, others); msg != "" {
			t.Errorf("%q refused: %s", in, msg)
		}
	}
	// A name with no letters or digits matches nothing.
	if msg := reasonProblem("run it", []string{"(+)"}); msg != "" {
		t.Errorf("empty name form refused: %s", msg)
	}
}

func TestCleanClientInfo(t *testing.T) {
	for in, want := range map[string]string{
		"claude-code 2.1.0":       "claude-code 2.1.0",
		" Claude\n“Desktop” 1.0 ": "Claude 'Desktop' 1.0",
		"Клод 1.0":                "1.0",
	} {
		if got := cleanClientInfo(in); got != want {
			t.Errorf("%q became %q, want %q", in, got, want)
		}
	}
}
