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
