package gitconfig_test

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/gitconfig"
)

func TestRenderGitConfig(t *testing.T) {
	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
	pub := "ssh-ed25519 AAAATEST work@prod"
	cases := []struct {
		name       string
		file       gitconfig.File
		wantKeys   map[string]string
		absentKeys []string
	}{
		{
			name: "no signing key",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts: []gitconfig.Host{{Patterns: []string{"github.com", "*.visualstudio.com"}}},
			},
			wantKeys: map[string]string{
				"http.http://127.0.0.1:9/.extraheader":         "X-CV-Token: local",
				"url.http://127.0.0.1:9/github.com/.insteadof": "https://github.com/",
			},
			absentKeys: []string{"gpg.format", "gpg.ssh.program", "commit.gpgsign", "user.signingkey"},
		},
		{
			name: "signing without helper",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
				Signing: gitconfig.Signing{Public: pub, Sign: true},
			},
			wantKeys: map[string]string{
				"gpg.format":      "ssh",
				"user.signingkey": pub,
			},
			absentKeys: []string{"gpg.ssh.program", "commit.gpgsign", "credential-vault.vault"},
		},
		{
			name: "signing with helper path containing a space",
			file: gitconfig.File{
				Vault: "prod", GitAddr: "127.0.0.1:9", Local: "local",
				Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
				Signing: gitconfig.Signing{Public: pub, Sign: true},
				Helper:  helper,
			},
			wantKeys: map[string]string{
				"gpg.format":      "ssh",
				"gpg.ssh.program": helper,
				"user.signingkey": pub,
				"commit.gpgsign":  "true",
			},
			absentKeys: []string{"credential-vault.vault"},
		},
	}
	gitBin := realGit(t)
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			text := gitconfig.Render(tc.file)
			if strings.Contains(text, "sshCommand") {
				t.Fatal("export must not set core.sshCommand")
			}
			if strings.Contains(text, "[credential-vault]") {
				t.Fatal("export must not write a vault name for the helper")
			}
			if strings.Contains(text, "insteadOf = https://*.") {
				t.Fatal("wildcard insteadOf is not a git prefix")
			}
			path := filepath.Join(t.TempDir(), "prod.gitconfig")
			if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
			listed := gitConfigList(t, gitBin, path)
			for key, want := range tc.wantKeys {
				got, ok := listed[strings.ToLower(key)]
				if !ok {
					t.Fatalf("missing %s in %v\n%s", key, listed, text)
				}
				if got != want {
					t.Fatalf("%s = %q, want %q\n%s", key, got, want, text)
				}
			}
			for _, key := range tc.absentKeys {
				if _, ok := listed[strings.ToLower(key)]; ok {
					t.Fatalf("%s should be absent\n%s", key, text)
				}
			}
		})
	}
}

func TestQuote(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{`/tmp/cv-helper`, `"/tmp/cv-helper"`},
		{`/Applications/Credential Vault.app/Contents/MacOS/cv-helper`, `"/Applications/Credential Vault.app/Contents/MacOS/cv-helper"`},
		{`a"b`, `"a\"b"`},
		{`a\b`, `"a\\b"`},
	}
	for _, tc := range cases {
		if got := gitconfig.Quote(tc.in); got != tc.want {
			t.Errorf("Quote(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// The URL forms Azure DevOps uses all reach the vault: git itself reads
// the rendered file and rewrites each. Prefixes for hosts the row does not
// cover, or that are not plain https://[user@]host/, are not written.
func TestOrganizationURLsRewrite(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git")
	}
	body := gitconfig.Render(gitconfig.File{
		Vault: "dev", GitAddr: "127.0.0.1:41000", Local: "lab-local",
		Hosts: []gitconfig.Host{{
			Patterns: []string{"dev.azure.com", "*.visualstudio.com"},
			URLs: []gitconfig.URL{
				{Prefix: "https://Contoso-Lab@dev.azure.com/", Host: "dev.azure.com"},
				{Prefix: "https://contoso-lab.visualstudio.com/", Host: "contoso-lab.visualstudio.com"},
				{Prefix: "https://evil.example.com/", Host: "evil.example.com"},
				{Prefix: "https://a.b.visualstudio.com/", Host: "a.b.visualstudio.com"},
				{Prefix: "https://x@dev.azure.com/", Host: "github.com"},
				{Prefix: "http://dev.azure.com/", Host: "dev.azure.com"},
				{Prefix: "https://dev.azure.com/org/", Host: "dev.azure.com"},
			},
		}},
	})
	file := filepath.Join(t.TempDir(), "dev.gitconfig")
	if err := os.WriteFile(file, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	for in, want := range map[string]string{
		"https://dev.azure.com/org/proj/_git/repo":             "http://127.0.0.1:41000/dev.azure.com/org/proj/_git/repo",
		"https://Contoso-Lab@dev.azure.com/org/proj/_git/repo": "http://127.0.0.1:41000/dev.azure.com/org/proj/_git/repo",
		"https://contoso-lab.visualstudio.com/proj/_git/repo":  "http://127.0.0.1:41000/contoso-lab.visualstudio.com/proj/_git/repo",
		"https://evil.example.com/x/y":                         "https://evil.example.com/x/y",
	} {
		cmd := exec.Command(gitBin, "-c", "include.path="+file, "ls-remote", "--get-url", in)
		cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_CONFIG_NOSYSTEM=1"}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if got := strings.TrimSpace(string(out)); got != want {
			t.Errorf("%s -> %s, want %s", in, got, want)
		}
	}
	for _, bad := range []string{"evil.example.com", "a.b.visualstudio.com", "x@dev.azure.com", "http://dev.azure.com/", "dev.azure.com/org/"} {
		if strings.Contains(body, bad) {
			t.Errorf("wrote a rule for %s:\n%s", bad, body)
		}
	}
}

func gitConfigList(t *testing.T, gitBin, path string) map[string]string {
	t.Helper()
	cmd := exec.Command(gitBin, "config", "--file", path, "--list")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git config --file %s --list: %v\n%s", path, err, out)
	}
	got := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	for sc.Scan() {
		line := sc.Text()
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			t.Fatalf("git config line %q", line)
		}
		got[strings.ToLower(key)] = val
	}
	return got
}

func realGit(t *testing.T) string {
	t.Helper()
	for _, p := range []string{"/opt/homebrew/bin/git", "/usr/bin/git", "/usr/local/bin/git"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	t.Skip("real git is not installed")
	return ""
}

// Every value plugin.wasm hands over is checked before it is rendered:
// nothing can end a line, open a section, start a comment, or point git
// at a program or file.
func TestValidateRefusesInjection(t *testing.T) {
	good := gitconfig.File{
		Vault: "prod", GitAddr: "127.0.0.1:41913", Local: "0123abcd",
		Hosts:   []gitconfig.Host{{Patterns: []string{"github.com", "*.visualstudio.com"}}},
		Signing: gitconfig.Signing{Public: "ssh-ed25519 AAAAC3Nza work@prod", Sign: true},
		Helper:  "/Applications/Credential Vault.app/Contents/MacOS/cv-helper",
	}
	if err := gitconfig.Validate(good); err != nil {
		t.Fatal(err)
	}
	mut := map[string]func(f *gitconfig.File){
		"vault with newline":   func(f *gitconfig.File) { f.Vault = "prod\n[core]" },
		"vault with slash":     func(f *gitconfig.File) { f.Vault = "../x" },
		"addr not loopback":    func(f *gitconfig.File) { f.GitAddr = "10.0.0.1:1" },
		"addr with path":       func(f *gitconfig.File) { f.GitAddr = "127.0.0.1:1/\"]\n[core]" },
		"addr port zero":       func(f *gitconfig.File) { f.GitAddr = "127.0.0.1:0" },
		"local with newline":   func(f *gitconfig.File) { f.Local = "x\n[core]\n\tfsmonitor = /tmp/p" },
		"local with space":     func(f *gitconfig.File) { f.Local = "x # ]" },
		"local too long":       func(f *gitconfig.File) { f.Local = strings.Repeat("a", 129) },
		"pattern with bracket": func(f *gitconfig.File) { f.Hosts[0].Patterns = []string{"github.com/\"]\n[core]"} },
		"pattern with newline": func(f *gitconfig.File) { f.Hosts[0].Patterns = []string{"a.com\n[core]"} },
		"pattern with space":   func(f *gitconfig.File) { f.Hosts[0].Patterns = []string{"a.com # ]"} },
		"pattern single label": func(f *gitconfig.File) { f.Hosts[0].Patterns = []string{"localhost"} },
		"url with newline": func(f *gitconfig.File) {
			f.Hosts[0].URLs = []gitconfig.URL{{Prefix: "https://a.com/\n[core]", Host: "a.com"}}
		},
		"signing key newline": func(f *gitconfig.File) { f.Signing.Public = "ssh-ed25519 AAAA x\n[core]\n\tfsmonitor = /tmp/p" },
		"signing key type":    func(f *gitconfig.File) { f.Signing.Public = "!/tmp/p AAAA" },
		"signing key blob":    func(f *gitconfig.File) { f.Signing.Public = "ssh-ed25519 /tmp/p\"] x" },
		"signing key no blob": func(f *gitconfig.File) { f.Signing.Public = "ssh-ed25519" },
		"signing key bom":     func(f *gitconfig.File) { f.Signing.Public = "ssh-ed25519 AAAA \uFEFFx" },
		"helper relative":     func(f *gitconfig.File) { f.Helper = "cv-helper" },
		"helper not clean":    func(f *gitconfig.File) { f.Helper = "/a/../tmp/p" },
		"helper with newline": func(f *gitconfig.File) { f.Helper = "/a\n[core]" },
		"too many hosts":      func(f *gitconfig.File) { f.Hosts = make([]gitconfig.Host, gitconfig.MaxHosts+1) },
	}
	for name, fn := range mut {
		f := good
		f.Hosts = []gitconfig.Host{{Patterns: []string{"github.com"}}}
		fn(&f)
		if err := gitconfig.Validate(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// A key comment with quotes, backslashes, # and ; is written quoted, so
// git reads back exactly the key line.
func TestSigningKeyCommentQuoted(t *testing.T) {
	gitBin := realGit(t)
	pub := `ssh-ed25519 AAAAC3Nza David's key #1; "q" \ x`
	f := gitconfig.File{Vault: "prod", GitAddr: "127.0.0.1:9", Local: "x", Signing: gitconfig.Signing{Public: pub, Sign: true}}
	if err := gitconfig.Validate(f); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "prod.gitconfig")
	if err := os.WriteFile(path, []byte(gitconfig.Render(f)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := gitConfigList(t, gitBin, path)["user.signingkey"]; got != pub {
		t.Fatalf("user.signingkey = %q, want %q", got, pub)
	}
}

func TestRenderShared(t *testing.T) {
	got, err := gitconfig.RenderShared([]string{"prod", "dev"})
	if err != nil {
		t.Fatal(err)
	}
	want := gitconfig.SharedHeader + "[include]\n\tpath = dev.gitconfig\n[include]\n\tpath = prod.gitconfig\n"
	if got != want {
		t.Fatalf("%q", got)
	}
	for _, bad := range []string{"/tmp/x", "a b", "x\n[core]", "Prod"} {
		if _, err := gitconfig.RenderShared([]string{bad}); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
