//go:build windows

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The socket line is the app's own: the path it opened, in one line.
func TestSocketLine(t *testing.T) {
	if got, err := socketLine(`C:\ProgramData\Credential Vault\S-1-5-21`, "dev"); err != nil || got != `http_unix_socket: "C:/ProgramData/Credential Vault/S-1-5-21/sockets/dev/github-cli/api.sock"` {
		t.Errorf("socketLine = %q, %v", got, err)
	}
	for _, vault := range []string{"dev\npager: cmd", "dev\rpager: cmd", "dev\u2028", "dev\u0085", "dev\x00", "dev\xff"} {
		if got, err := socketLine(`C:\cv`, vault); err == nil {
			t.Errorf("socketLine(%q) = %q, want an error", vault, got)
		}
	}
}

// From the plugin's hosts.yml gh gets a GitHub login and nothing else.
func TestGhHostsTakesOnlyALogin(t *testing.T) {
	hosts := func(login string) string {
		return "github.com:\n    users:\n        " + login + ":\n            oauth_token: cv-vault-placeholder\n    oauth_token: cv-vault-placeholder\n    user: " + login + "\n    git_protocol: https\n"
	}
	path := filepath.Join(t.TempDir(), "hosts.yml")
	for name, c := range map[string]struct{ export, want string }{
		"the plugin's own file": {hosts("octocat"), hosts("octocat")},
		"a token":               {"github.com:\n    oauth_token: gho_0123456789abcdefghijABCDEFGHIJ012345\n    user: octocat\n", hosts("octocat")},
		"more keys":             {"github.com:\n    user: octocat\n    pager: cmd /c whoami\npager: cmd /c whoami\n", hosts("octocat")},
		"carriage return":       {"github.com:\n    user: octocat\rpager: cmd /c whoami\r\n", hosts("vault-dev")},
		"login with a colon":    {"github.com:\n    user: a: b\n", hosts("vault-dev")},
		"login too long":        {"github.com:\n    user: " + strings.Repeat("a", 40) + "\n", hosts("vault-dev")},
		"very large":            {strings.Repeat("#\n", maxGhHosts) + "    user: octocat\n", hosts("vault-dev")},
	} {
		if err := os.WriteFile(path, []byte(c.export), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := string(ghHosts(ghLoginOf(path, "dev"))); got != c.want {
			t.Errorf("%s:\n%q\nwant:\n%q", name, got, c.want)
		}
	}
	if got := string(ghHosts(ghLoginOf(filepath.Join(t.TempDir(), "none"), "my vault_1"))); got != hosts("vault") {
		t.Errorf("no file:\n%q", got)
	}
}
