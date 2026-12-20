package rules_test

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/rules"
)

func TestMatch(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		rule string
		host string
		port int
		want bool
	}{
		{name: "exact", rule: "github.com:443", host: "github.com", port: 443, want: true},
		{name: "exact case", rule: "GitHub.COM:443", host: "github.com", port: 443, want: true},
		{name: "exact dest case", rule: "github.com:443", host: "GitHub.COM", port: 443, want: true},
		{name: "exact other port", rule: "github.com:443", host: "github.com", port: 80, want: false},
		{name: "exact other host", rule: "github.com:443", host: "api.github.com", port: 443, want: false},
		{name: "localhost", rule: "localhost:443", host: "localhost", port: 443, want: true},
		{name: "localhost case", rule: "LocalHost:22", host: "localhost", port: 22, want: true},

		{name: "one label", rule: "*.example.com:443", host: "a.example.com", port: 443, want: true},
		{name: "two labels", rule: "*.example.com:443", host: "a.b.example.com", port: 443, want: true},
		{name: "three labels", rule: "*.example.com:443", host: "a.b.c.example.com", port: 443, want: true},
		{name: "same label twice", rule: "*.example.com:443", host: "example.com.example.com", port: 443, want: true},
		{name: "wildcard case", rule: "*.Example.COM:443", host: "A.example.com", port: 443, want: true},
		{name: "apex", rule: "*.example.com:443", host: "example.com", port: 443, want: false},
		{name: "suffix glued", rule: "*.example.com:443", host: "notexample.com", port: 443, want: false},
		{name: "parent of suffix", rule: "*.example.com:443", host: "example.com.evil.com", port: 443, want: false},
		{name: "wrong parent", rule: "*.example.com:443", host: "a.example.org", port: 443, want: false},
		{name: "wildcard other port", rule: "*.example.com:443", host: "a.example.com", port: 8443, want: false},
		{name: "deeper wildcard hits", rule: "*.a.example.com:443", host: "b.a.example.com", port: 443, want: true},
		{name: "deeper wildcard multi", rule: "*.a.example.com:443", host: "c.b.a.example.com", port: 443, want: true},
		{name: "deeper wildcard apex", rule: "*.a.example.com:443", host: "a.example.com", port: 443, want: false},
		{name: "visualstudio one", rule: "*.visualstudio.com:443", host: "dev.visualstudio.com", port: 443, want: true},
		{name: "visualstudio two", rule: "*.visualstudio.com:443", host: "a.b.visualstudio.com", port: 443, want: true},
		{name: "visualstudio apex", rule: "*.visualstudio.com:443", host: "visualstudio.com", port: 443, want: false},
		{name: "visualstudio foreign", rule: "*.visualstudio.com:443", host: "dev.visualstudio.com.evil.com", port: 443, want: false},

		{name: "ip dest exact", rule: "example.com:443", host: "1.2.3.4", port: 443, want: false},
		{name: "ip dest wildcard", rule: "*.example.com:443", host: "1.2.3.4", port: 443, want: false},
		{name: "ip dest ipv6", rule: "example.com:443", host: "::1", port: 443, want: false},
		{name: "ip rule", rule: "8.8.8.8:443", host: "8.8.8.8", port: 443, want: false},
		{name: "numeric looking name", rule: "*.8.8.8:443", host: "8.8.8.8", port: 443, want: false},
		{name: "short ipv4", rule: "127.1:443", host: "127.1", port: 443, want: false},
		{name: "short ipv4 name rule", rule: "example.com:443", host: "127.1", port: 443, want: false},
		{name: "octal ipv4", rule: "0177.0.0.1:443", host: "0177.0.0.1", port: 443, want: false},
		{name: "octal ipv4 name rule", rule: "example.com:443", host: "0177.0.0.1", port: 443, want: false},
		{name: "padded octal", rule: "10.0.0.010:443", host: "10.0.0.010", port: 443, want: false},
		{name: "padded octal name rule", rule: "example.com:443", host: "10.0.0.010", port: 443, want: false},
		{name: "five numeric labels", rule: "1.2.3.4.5:443", host: "1.2.3.4.5", port: 443, want: false},
		{name: "five numeric name rule", rule: "example.com:443", host: "1.2.3.4.5", port: 443, want: false},
		{name: "numeric wildcard", rule: "*.1.2.3:443", host: "a.1.2.3", port: 443, want: false},
		{name: "numeric wildcard suffix", rule: "*.example.com:443", host: "1.2.3", port: 443, want: false},
		{name: "hex labels", rule: "0x7f.0x0.0x0.0x1:443", host: "0x7f.0x0.0x0.0x1", port: 443, want: false},
		{name: "hex wildcard", rule: "*.0x7f.0x1:443", host: "0x7f.0x1", port: 443, want: false},

		{name: "empty label", rule: "*.example.com:443", host: "a..example.com", port: 443, want: false},
		{name: "port zero", rule: "example.com:443", host: "example.com", port: 0, want: false},
		{name: "port high", rule: "example.com:443", host: "example.com", port: 65536, want: false},
		{name: "not a rule", rule: "example.com", host: "example.com", port: 443, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := rules.Match(tt.rule, tt.host, tt.port); got != tt.want {
				t.Fatalf("Match(%q, %q, %d) = %v, want %v", tt.rule, tt.host, tt.port, got, tt.want)
			}
		})
	}
}

func TestPackageDoesNotImportFakes(t *testing.T) {
	cmd := exec.Command("go", "list", "-deps", "-f", "{{.ImportPath}}", ".")
	cmd.Env = withoutGOFLAGS(os.Environ())
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go list -deps: %v\n%s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.Contains(line, "/core/fakes/") {
			t.Fatalf("core/rules imports a fakes package: %s", line)
		}
	}
}

func withoutGOFLAGS(env []string) []string {
	out := make([]string, 0, len(env))
	for _, e := range env {
		if strings.HasPrefix(e, "GOFLAGS=") {
			continue
		}
		out = append(out, e)
	}
	return out
}
