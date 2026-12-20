package engine

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/gitconfig"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Spellings git accepts that put a key git runs, or an include of any
// file, past a reader that looks at lines one by one: a key after the
// section header on the same line with a trailing comment, upper case,
// quotes, continuation lines, a byte-order mark, includeIf. Every one is
// refused by the strict reader and, when git is installed, by git's own
// reading.
var gitBypassBodies = []struct {
	name   string
	shared bool
	body   string
}{
	{"plain-fsmonitor", false, "[core]\n\tfsmonitor = /tmp/placeholder-never-run\n"},
	{"same-line-fsmonitor", false, "[core] fsmonitor = /tmp/placeholder-never-run # ]\n"},
	{"same-line-sshcommand", false, "[core] sshCommand = /tmp/placeholder-never-run # ]\n"},
	{"same-line-alias", false, "[alias] st = !/tmp/placeholder-never-run # ]\n"},
	{"same-line-no-comment", false, "[core] fsmonitor = /tmp/placeholder-never-run\n"},
	{"same-line-semicolon", false, "[core] fsmonitor = /tmp/placeholder-never-run ; ]\n"},
	{"same-line-quoted", false, "[core] fsmonitor = \"/tmp/placeholder-never-run\" # ]\n"},
	{"same-line-upper", false, "[CORE] FSMONITOR = /tmp/placeholder-never-run # ]\n"},
	{"same-line-hash-nospace", false, "[core] fsmonitor = /tmp/placeholder-never-run #]\n"},
	{"continuation", false, "[core]\n\tfsmonitor = /tmp/placeholder-\\\nnever-run\n"},
	{"continuation-same-line", false, "[core] fsmonitor = /tmp/placeholder-\\\nnever-run # ]\n"},
	{"credential-same-line", false, "[credential] helper = !/tmp/placeholder-never-run # ]\n"},
	{"credential-helper", false, "[credential]\n\thelper = !/tmp/placeholder-never-run\n"},
	{"subsection-same-line", false, "[gpg \"ssh\"] program = /tmp/placeholder-never-run # ]\n"},
	{"legacy-subsection", false, "[gpg.ssh]\n\tprogram = /tmp/placeholder-never-run\n"},
	{"section-comment", false, "[core] # comment\n\tfsmonitor = /tmp/placeholder-never-run\n"},
	{"utf8-bom", false, "\uFEFF[core] fsmonitor = /tmp/placeholder-never-run # ]\n"},
	{"mixed-allowed-same-line", false, "[url \"http://127.0.0.1:1/github.com/\"]\n\tinsteadOf = https://github.com/\n[core] fsmonitor = /tmp/placeholder-never-run # ]\n"},
	{"allowed-section-same-line", false, "[url \"http://127.0.0.1:1/github.com/\"] insteadOf = https://github.com/ # ]\n"},
	{"http-section-other-key", false, "[http] sslCAInfo = /tmp/placeholder-other.cfg # ]\n"},
	{"include-in-vault-file", false, "[include]\n\tpath = /tmp/placeholder-other.cfg\n"},
	{"url-to-remote-host", false, "[url \"https://evil.example/\"]\n\tinsteadOf = https://github.com/\n"},
	{"signingkey-other-program", false, "[gpg \"ssh\"]\n\tprogram = /tmp/placeholder-never-run\n"},
	{"cr-line", false, "[core]\r\tfsmonitor = /tmp/placeholder-never-run\n"},
	{"shared-include-same-line", true, "[include] path = /tmp/placeholder-other.cfg # ]\n"},
	{"shared-include-std", true, "[include]\n\tpath = /tmp/placeholder-other.cfg\n"},
	{"shared-include-quoted", true, "[include]\n\tpath = \"/tmp/placeholder-other.cfg\"\n"},
	{"shared-include-continuation", true, "[include]\n\tpath = /tmp/placeholder-\\\nother.cfg\n"},
	{"shared-includeif", true, "[includeIf \"gitdir:/\"] path = /tmp/placeholder-other.cfg # ]\n"},
	{"shared-includeif-std", true, "[includeIf \"gitdir:/\"]\n\tpath = prod.gitconfig\n"},
	{"shared-include-hash-nospace", true, "[include] path = /tmp/placeholder-other.cfg #]\n"},
	{"shared-include-relative-up", true, "[include]\n\tpath = ../prod.gitconfig\n"},
	{"shared-core", true, "[core]\n\tfsmonitor = /tmp/placeholder-never-run\n"},
}

func withGit(t *testing.T, path string) {
	t.Helper()
	old := gitBinary
	gitBinary = func() string { return path }
	t.Cleanup(func() { gitBinary = old })
}

func requireGit(t *testing.T) string {
	t.Helper()
	g := findGit()
	if g == "" {
		t.Skip("git is not installed")
	}
	return g
}

func TestGitFilterRefusesBypasses(t *testing.T) {
	modes := map[string]string{"strict-only": ""}
	if g := findGit(); g != "" {
		modes["with-git"] = g
	}
	for mode, git := range modes {
		t.Run(mode, func(t *testing.T) {
			withGit(t, git)
			e := &Engine{root: t.TempDir(), helper: "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"}
			for _, c := range gitBypassBodies {
				name := "prod.gitconfig"
				if c.shared {
					name = "config"
				}
				if err := e.filterGitConfig(name, []byte(c.body)); err == nil {
					t.Errorf("%s: %q was accepted", c.name, c.body)
				}
			}
		})
	}
}

// Each layer refuses the bypasses on its own: the strict reader, and
// git's reading compared with the allow list.
func TestGitStrictReaderAndGitListEachRefuse(t *testing.T) {
	git := findGit()
	for _, c := range gitBypassBodies {
		if _, err := parseGitConfigStrict([]byte(c.body), c.shared); err == nil {
			ents, _ := parseGitConfigStrict([]byte(c.body), c.shared)
			if checkGitEntries(ents, c.shared, "/x/cv-helper") == nil {
				t.Errorf("strict reader accepted %s", c.name)
			}
		}
		// This one only puts an allowed key on the header line: git's
		// reading is harmless, and the strict reader refuses the form.
		if git == "" || c.name == "allowed-section-same-line" {
			continue
		}
		listed, err := gitListConfig(git, []byte(c.body))
		if err != nil {
			continue // git itself rejects the file: refused
		}
		if checkGitEntries(listed, c.shared, "/x/cv-helper") == nil {
			t.Errorf("git's own reading of %s passed the allow list: %+v", c.name, listed)
		}
	}
}

func TestGitStrictReaderRules(t *testing.T) {
	refused := []struct{ name, body string }{
		{"key after header", "[http] extraHeader = x\n"},
		{"comment after header", "[http] # c\n"},
		{"semicolon after header", "[http] ; c\n"},
		{"unknown section", "[core]\n"},
		{"unknown section upper", "[Core]\n"},
		{"legacy subsection", "[http.x]\n"},
		{"escape in subsection", "[http \"a\\\"b\"]\n"},
		{"continuation", "[http]\n\textraHeader = a\\\n"},
		{"inline comment", "[http]\n\textraHeader = a # b\n"},
		{"key without value", "[commit]\n\tgpgsign\n"},
		{"newline escape", "[http]\n\textraHeader = \"a\\nb\"\n"},
		{"unclosed quote", "[http]\n\textraHeader = \"a\n"},
		{"bom", "\uFEFF[http]\n"},
		{"control", "[http]\n\textraHeader = a\x01\n"},
		{"key outside section", "extraHeader = a\n"},
	}
	for _, c := range refused {
		if _, err := parseGitConfigStrict([]byte(c.body), false); err == nil {
			t.Errorf("%s: %q accepted", c.name, c.body)
		}
	}
	if _, err := parseGitConfigStrict([]byte("[include]\n\tpath = prod.gitconfig\n"), false); err == nil {
		t.Error("[include] accepted in a vault file")
	}
	if _, err := parseGitConfigStrict([]byte("[http]\n"), true); err == nil {
		t.Error("[http] accepted in the shared file")
	}
	got, err := parseGitConfigStrict([]byte("# c\n[gpg \"ssh\"]\n\tprogram = \"/A B/\\\"x\\\\\"\n[user]\n  signingkey =  \"ssh-ed25519 AAAA a#b;c\"  \n"), false)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].fullKey() != "gpg.ssh.program" || got[0].value != `/A B/"x\` || got[1].value != "ssh-ed25519 AAAA a#b;c" {
		t.Fatalf("%+v", got)
	}
}

func renderedConfigs(helper string) []gitconfig.File {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKk work@prod"
	return []gitconfig.File{
		{Vault: "prod", GitAddr: "127.0.0.1:41913", Local: "0123abcd"},
		{Vault: "prod", GitAddr: "127.0.0.1:41913", Local: "lab-local", Hosts: []gitconfig.Host{
			{Patterns: []string{"github.com", "*.visualstudio.com"}},
			{Patterns: []string{"dev.azure.com", "*.visualstudio.com"}, URLs: []gitconfig.URL{
				{Prefix: "https://Contoso-Lab@dev.azure.com/", Host: "dev.azure.com"},
				{Prefix: "https://contoso-lab.visualstudio.com/", Host: "contoso-lab.visualstudio.com"},
				{Prefix: "https://evil.example.com/", Host: "evil.example.com"},
			}},
		}},
		{Vault: "prod", GitAddr: "127.0.0.1:9", Local: "x", Hosts: []gitconfig.Host{{Patterns: []string{"github.com"}}}, Signing: gitconfig.Signing{Public: pub, Sign: true}},
		{Vault: "prod", GitAddr: "127.0.0.1:9", Local: "x", Hosts: []gitconfig.Host{{Patterns: []string{"github.com"}}}, Signing: gitconfig.Signing{Public: pub, Sign: true}, Helper: helper},
		{Vault: "prod", GitAddr: "127.0.0.1:9", Local: "x", Signing: gitconfig.Signing{Public: "ssh-ed25519 AAAA David's key #1; \"quoted\" \\ 키", Sign: true}, Helper: helper},
	}
}

// What the app renders passes both layers, and git lists only allowed keys.
func TestGitFilterAcceptsRenderedConfigs(t *testing.T) {
	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
	modes := map[string]string{"strict-only": ""}
	if g := findGit(); g != "" {
		modes["with-git"] = g
	}
	for mode, git := range modes {
		t.Run(mode, func(t *testing.T) {
			withGit(t, git)
			e := &Engine{root: t.TempDir(), helper: helper}
			for i, f := range renderedConfigs(helper) {
				if err := gitconfig.Validate(f); err != nil {
					t.Fatalf("config %d: Validate: %v", i, err)
				}
				body := gitconfig.Render(f)
				if err := e.filterGitConfig("prod.gitconfig", []byte(body)); err != nil {
					t.Fatalf("config %d refused: %v\n%s", i, err, body)
				}
			}
			shared, err := renderSharedGit(map[string][]byte{"prod": nil, "dev": nil, "a-1": nil})
			if err != nil {
				t.Fatal(err)
			}
			if err := e.filterGitConfig("config", shared); err != nil {
				t.Fatalf("shared refused: %v\n%s", err, shared)
			}
			empty, _ := renderSharedGit(nil)
			if err := e.filterGitConfig("config", empty); err != nil {
				t.Fatalf("empty shared refused: %v", err)
			}
		})
	}
}

func TestGitListsOnlyAllowedKeysForRenderedConfigs(t *testing.T) {
	git := requireGit(t)
	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
	allowed := func(key string) bool {
		switch {
		case key == "user.signingkey", key == "gpg.format", key == "commit.gpgsign", key == "gpg.ssh.program":
			return true
		case strings.HasPrefix(key, "url.http://127.0.0.1:") && strings.HasSuffix(key, ".insteadof"):
			return true
		case strings.HasPrefix(key, "http.http://127.0.0.1:") && strings.HasSuffix(key, ".extraheader"):
			return true
		}
		return false
	}
	for i, f := range renderedConfigs(helper) {
		listed, err := gitListConfig(git, []byte(gitconfig.Render(f)))
		if err != nil {
			t.Fatal(err)
		}
		if len(listed) == 0 {
			t.Fatalf("config %d: git listed nothing", i)
		}
		for _, ent := range listed {
			if !allowed(ent.fullKey()) {
				t.Errorf("config %d: git lists %s", i, ent.fullKey())
			}
			if ent.fullKey() == "gpg.ssh.program" && ent.value != helper {
				t.Errorf("config %d: gpg.ssh.program = %q", i, ent.value)
			}
		}
	}
	shared, _ := renderSharedGit(map[string][]byte{"prod": nil, "dev": nil})
	listed, err := gitListConfig(git, shared)
	if err != nil {
		t.Fatal(err)
	}
	if len(listed) != 2 {
		t.Fatalf("shared lists %+v", listed)
	}
	for _, ent := range listed {
		if ent.fullKey() != "include.path" || strings.Contains(ent.value, "/") {
			t.Errorf("shared lists %s=%s", ent.fullKey(), ent.value)
		}
	}
}

// git config --list reads the file and runs nothing it names: not
// core.fsmonitor, core.sshCommand, an alias, a credential helper, a pager
// or an editor, and with --no-includes it does not open an included file.
func TestGitListRunsNothing(t *testing.T) {
	git := requireGit(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	prog := filepath.Join(dir, "prog")
	if err := os.WriteFile(prog, []byte("#!/bin/sh\ntouch "+marker+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	inc := filepath.Join(dir, "inc.cfg")
	if err := os.WriteFile(inc, []byte("[core]\n\tpager = "+prog+"\n[alias]\n\tincluded = yes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	body := "[core]\n\tfsmonitor = " + prog + "\n\tsshCommand = " + prog + "\n\tpager = " + prog + "\n\teditor = " + prog + "\n\thooksPath = " + dir + "\n" +
		"[alias]\n\tconfig = !" + prog + "\n\tst = !" + prog + "\n" +
		"[credential]\n\thelper = !" + prog + "\n" +
		"[pager]\n\tconfig = " + prog + "\n" +
		"[include]\n\tpath = " + inc + "\n" +
		"[includeIf \"gitdir:/\"]\n\tpath = " + inc + "\n"
	listed, err := gitListConfig(git, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("git config --list ran a program named in the file")
	}
	keys := map[string]bool{}
	for _, ent := range listed {
		keys[ent.fullKey()] = true
	}
	if keys["alias.included"] {
		t.Fatal("git followed an include")
	}
	for _, k := range []string{"core.fsmonitor", "core.sshcommand", "alias.st", "credential.helper", "include.path"} {
		if !keys[k] {
			t.Fatalf("git did not list %s: %v", k, keys)
		}
	}
	// And the filter refuses it.
	withGit(t, git)
	e := &Engine{root: t.TempDir()}
	if err := e.filterGitConfig("prod.gitconfig", []byte(body)); err == nil {
		t.Fatal("filter accepted the file")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the filter ran a program named in the file")
	}
}

func TestParseGitList(t *testing.T) {
	got, err := parseGitList([]byte("url.http://127.0.0.1:1/github.com/.insteadof\nhttps://github.com/\x00gpg.ssh.program\n/a b\x00user.signingkey\nx\ny\x00"))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 3 || got[0].section != "url" || got[0].subsection != "http://127.0.0.1:1/github.com/" || got[0].key != "insteadof" ||
		got[1].subsection != "ssh" || got[2].value != "x\ny" {
		t.Fatalf("%+v", got)
	}
	if _, err := parseGitList([]byte("core.bare\x00")); err == nil {
		t.Fatal("key without value accepted")
	}
}

func TestRenderSharedGitRefusesBadNames(t *testing.T) {
	for _, v := range []string{"../x", "a/b", "A", "x y", "a\nb", ""} {
		if _, err := renderSharedGit(map[string][]byte{v: nil}); err == nil {
			t.Errorf("vault %q accepted", v)
		}
	}
}

// Git's raw export is refused outright: plugin-written git config text is
// never judged or written. The gitConfig method is the Git plugin's only.
func TestGitRawExportRefusedAndGitConfigOfficialOnly(t *testing.T) {
	e := &Engine{root: t.TempDir()}
	m := &manifest.Manifest{ID: "git", Repository: manifest.OfficialRepository, Exports: []string{"config", "{{vault}}.gitconfig"}}
	req, err := protocol.NewRequest(protocol.NumberID(1), protocol.MethodExport, protocol.ExportParams{
		Name:          "prod.gitconfig",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("[url \"http://127.0.0.1:1/github.com/\"]\n\tinsteadOf = https://github.com/\n")),
	})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := e.hostExport("prod", "git", m, req)
	// The reply tells an old Git (which shows it as its status) to update.
	if !strings.Contains(string(raw), gitUpdateMessage) || !strings.Contains(string(raw), `"error"`) {
		t.Fatalf("raw export: %s", raw)
	}
	if _, err := os.Stat(filepath.Join(e.root, "exports", "git", "prod.gitconfig")); err == nil {
		t.Fatal("raw git export was written")
	}

	gc, err := protocol.NewRequest(protocol.NumberID(2), protocol.MethodGitConfig, protocol.GitConfigParams{Local: "x"})
	if err != nil {
		t.Fatal(err)
	}
	for _, other := range []*manifest.Manifest{
		{ID: "git", Repository: "github.com/example/cv-git"},
		{ID: "hello", Repository: manifest.OfficialRepository},
	} {
		raw, _ := e.hostGitConfig("prod", other.ID, other, gc)
		if !strings.Contains(string(raw), "method not found") {
			t.Fatalf("%s/%s: %s", other.Repository, other.ID, raw)
		}
	}
	// Unknown fields (such as a text body) are refused.
	bad := protocol.Request{ID: protocol.NumberID(3), Method: protocol.MethodGitConfig, Params: []byte(`{"local":"x","text":"[core]"}`)}
	raw, _ = e.hostGitConfig("prod", "git", m, bad)
	if !strings.Contains(string(raw), "invalid gitConfig params") {
		t.Fatalf("unknown field: %s", raw)
	}
}

func TestPluginNoticeByVersion(t *testing.T) {
	e := &Engine{}
	official := manifest.OfficialRepository
	for _, tc := range []struct {
		rec  installer.Record
		want string
	}{
		{installer.Record{ID: "git", Version: "0.1.0", Repository: official}, gitUpdateMessage},
		{installer.Record{ID: "git", Version: "0.1.9", Repository: official}, gitUpdateMessage},
		{installer.Record{ID: "git", Version: "0.2.0", Repository: official}, ""},
		{installer.Record{ID: "git", Version: "1.0.0", Repository: official}, ""},
		{installer.Record{ID: "git", Version: "0.1.0", Repository: "github.com/acme/git"}, ""},
		{installer.Record{ID: "kubernetes", Version: "0.1.0", Repository: official}, ""},
	} {
		if got := e.pluginNotice("prod", tc.rec); got != tc.want {
			t.Errorf("%s %s %s: notice %q, want %q", tc.rec.ID, tc.rec.Version, tc.rec.Repository, got, tc.want)
		}
	}
}
