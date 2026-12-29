package sshhost

import "testing"

func TestClean(t *testing.T) {
	for in, want := range map[string]string{
		"github.com": "github.com", " git@github.com ": "github.com", "ssh root@10.0.0.4": "10.0.0.4",
		"Prod_1": "Prod_1", "*.example.com": "*.example.com", "2001:db8::1": "2001:db8::1", "a": "a",
	} {
		if got, err := Clean(in); err != nil || got != want {
			t.Errorf("Clean(%q) = %q, %v", in, got, err)
		}
	}
	for _, in := range []string{
		"", "*", "!a", "-oProxyCommand=x", "a b", "a\nb", `a"b`, "a:22", "a/b", "a..b", "*.", "*a", "a*", "a,b", "a?", "é.com", "fe80::1%en0", "%h", "$HOME", "#a",
	} {
		if got, err := Clean(in); err == nil {
			t.Errorf("Clean(%q) = %q, want an error", in, got)
		}
	}
}

func TestCovers(t *testing.T) {
	for _, c := range []struct {
		p, h string
		want bool
	}{
		{"*.x.com", "a.x.com", true}, {"*.x.com", "a.b.x.com", true}, {"*.x.com", "*.b.x.com", true},
		{"*.x.com", "x.com", false}, {"*.x.com", "ax.com", false}, {"*.x.com", "*.x.com", false},
		{"*.b.x.com", "*.x.com", false}, {"a.x.com", "a.x.com", false},
	} {
		if Covers(c.p, c.h) != c.want {
			t.Errorf("Covers(%q, %q) = %v", c.p, c.h, !c.want)
		}
	}
}
