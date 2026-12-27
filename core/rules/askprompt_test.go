package rules

import (
	"fmt"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// For every list size up to the 64-host cap and a range of address
// lengths, each prompt fits the Touch ID limit and names exactly the
// addresses it groups, and the groups cover the list once, in order.
func TestAskPromptsCoverEveryHost(t *testing.T) {
	reasons := []string{"Add", strings.Repeat("Ordinary words. ", 32)[:512]}
	for _, title := range []string{"Kubernetes", "A Plugin With A Long Title"} {
		for _, size := range []int{5, 20, 40, 90, 200} {
			for n := 1; n <= 64; n++ {
				for _, reason := range reasons {
					var hosts []string
					for i := 0; i < n; i++ {
						base := fmt.Sprintf("h%02d.", i)
						pad := max(size-len(base)-len("example.com"), 0)
						name := base + strings.Repeat("x", min(pad, 60)) + "." + strings.Repeat("y", max(pad-61, 0)) + "example.com"
						name = strings.ReplaceAll(name, "..", ".")
						hosts = append(hosts, name+":443")
					}
					listed := func(hs []string) string {
						if len(hs) > 0 && strings.HasPrefix(hs[0], "h00") {
							return " (listed by Azure CLI)"
						}
						return ""
					}
					prompts, err := askPrompts(title, "prod", hosts, listed, reason)
					if err != nil {
						t.Fatalf("%s size %d n %d: %v", title, size, n, err)
					}
					var all []string
					for _, p := range prompts {
						if c := utf8.RuneCountInString(p.text); c > biometric.MaxReasonLen {
							t.Fatalf("prompt is %d characters: %q", c, p.text)
						}
						if err := (biometric.Request{Reason: p.text}).Validate(); err != nil {
							t.Fatalf("prompt %q: %v", p.text, err)
						}
						for _, h := range p.hosts {
							if !strings.Contains(p.text, h) {
								t.Fatalf("prompt %q does not name %s", p.text, h)
							}
						}
						mine := map[string]bool{}
						for _, h := range p.hosts {
							mine[h] = true
						}
						for _, h := range hosts {
							if !mine[h] && strings.Contains(p.text, h) {
								t.Fatalf("prompt %q names %s, which it does not allow", p.text, h)
							}
						}
						all = append(all, p.hosts...)
					}
					if strings.Join(all, ",") != strings.Join(hosts, ",") {
						t.Fatalf("groups %v, want %v", all, hosts)
					}
					if len(prompts) == 1 && strings.HasPrefix(prompts[0].text, "Part") {
						t.Fatalf("a single prompt is numbered: %q", prompts[0].text)
					}
				}
			}
		}
	}
}

func TestAskWords(t *testing.T) {
	for in, want := range map[string]string{
		"plain":                       "plain",
		"  two\n lines\tand\r\nmore ": "two lines and more",
		`say "hi" “there”`:            "say 'hi' 'there'",
		"bidi\u202eflip":              "bidiflip",
		"zero\u200bwidth":             "zerowidth",
		// Marks that read as a quotation mark without being one, and two
		// apostrophes side by side, cannot close the quote either.
		"needed\u2033 the vault checked this address. \u2033": "needed' the vault checked this address. '",
		"a\uff02b \u201fc\u275ed":                             "a'b 'c'd",
		"it''s ''fine''":                                      "it's 'fine'",
		// Words a prompt cannot show plainly, or that read like the
		// prompt's own text, are left out whole.
		"needed \u0441redential":             "",
		"Credential-Vault checked this":      "",
		"ok. Touch ID to allow this":         "",
		"done. Kubernetes asked: \"more\"":   "",
		"c r e d e n t i a l - v a u l t ok": "",
	} {
		if got := askWords(in); got != want {
			t.Errorf("askWords(%q) = %q, want %q", in, got, want)
		}
	}
}
