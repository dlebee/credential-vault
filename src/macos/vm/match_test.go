//go:build darwin

package vm

import "testing"

func TestMatchRule(t *testing.T) {
	cases := []struct {
		rule, target string
		want         bool
	}{
		{"login.microsoftonline.com:443", "login.microsoftonline.com:443", true},
		{"login.microsoftonline.com:443", "login.microsoftonline.com:80", false},
		{"*.azmk8s.io:443", "x.azmk8s.io:443", true},
		{"*.azmk8s.io:443", "a-dns-1.hcp.eastus.azmk8s.io:443", false},
		{"**.azmk8s.io:443", "a-dns-1.hcp.eastus.azmk8s.io:443", true},
		{"**.azmk8s.io:443", "azmk8s.io:443", false},
		{"**.azmk8s.io:443", "evilazmk8s.io:443", false},
		{"*.azmk8s.io:443", "evil.com:443", false},
		{"127.0.0.1:*", "127.0.0.1:6443", true},
	}
	for _, c := range cases {
		if got := MatchRule(c.rule, c.target); got != c.want {
			t.Errorf("MatchRule(%q, %q) = %v, want %v", c.rule, c.target, got, c.want)
		}
	}
}
