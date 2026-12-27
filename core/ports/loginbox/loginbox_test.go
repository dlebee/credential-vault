package loginbox

import (
	"strings"
	"testing"
)

func TestValidate(t *testing.T) {
	ok := []Request{
		{URL: "https://github.com/login/device", Code: "ABCD-1234", Title: "GitHub sign-in"},
		{URL: "https://microsoft.com/devicelogin"},
		{URL: "https://example.com/a?b=c&d=e#f"},
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("%+v: %v", r, err)
		}
	}
	bad := []Request{
		{},
		{URL: "http://example.com/"},
		{URL: "javascript:alert(1)"},
		{URL: "https://example.com/ a"},
		{URL: `https://example.com/"$(reboot)"`},
		{URL: "https://user:pass@example.com/"},
		{URL: "https:///nohost"},
		{URL: "https://github.com%E2%80%8B.example/"},
		{URL: "https://github.com=x.example/"},
		{URL: "https://example.com/" + strings.Repeat("a", MaxURLLen)},
		{URL: "https://example.com/", Code: "AB CD"},
		{URL: "https://example.com/", Code: `AB"CD`},
		{URL: "https://example.com/", Code: strings.Repeat("A", MaxCodeLen+1)},
		{URL: "https://example.com/", Title: "a\nb"},
		{URL: "https://example.com/", Title: strings.Repeat("t", MaxTitleLen+1)},
	}
	for _, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("%+v was accepted", r)
		}
	}
}

// The window says which host the box was opened at. A long host keeps its
// end, which says whose it is.
func TestWindowTitle(t *testing.T) {
	long := "github.com." + strings.Repeat("a", 60) + ".evil.example"
	for _, c := range []struct{ url, title, want string }{
		{"https://cloud.linode.com/profile/tokens", "Linode token", "Opened at cloud.linode.com: Linode token (throwaway browser)"},
		{"https://EVIL.example:8443/github.com?u=github.com#github.com", "“GitHub CLI” (evil) token", "Opened at evil.example: “GitHub CLI” (evil) token (throwaway browser)"},
		{"https://example.com/", "", "Opened at example.com: Sign in (throwaway browser)"},
		{"https://" + long + "/", "x", "Opened at …" + long[len(long)-60:] + ": x (throwaway browser)"},
	} {
		if err := (Request{URL: c.url, Title: c.title}).Validate(); err != nil {
			t.Errorf("%s: %v", c.url, err)
		}
		if got := WindowTitle(c.url, c.title); got != c.want {
			t.Errorf("WindowTitle(%q, %q) = %q, want %q", c.url, c.title, got, c.want)
		}
	}
}

func TestBoxLabel(t *testing.T) {
	for in, want := range map[string]string{
		"DigitalOcean":          "DigitalOcean",
		"  Linode  (Akamai) ":   "Linode Akamai",
		"a\nb":                  "ab",
		strings.Repeat("x", 50): strings.Repeat("x", MaxLabelLen),
		"$$$":                   "",
	} {
		if got := BoxLabel(in); got != want {
			t.Errorf("BoxLabel(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestTokenRequestValidate(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	ok := TokenRequest{URL: "https://cloud.digitalocean.com/account/api/tokens", Title: "DigitalOcean", Label: "DigitalOcean", Key: key}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, r := range []TokenRequest{
		{URL: ok.URL, Label: "", Key: key},
		{URL: ok.URL, Label: "a_b", Key: key},
		{URL: ok.URL, Label: "x", Key: "short"},
		{URL: ok.URL, Label: "x", Key: strings.Repeat("A", 43) + " "},
		{URL: "http://example.com/", Label: "x", Key: key},
	} {
		if err := r.Validate(); err == nil {
			t.Errorf("%+v accepted", r)
		}
	}
}
