//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/toolcheck"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// In a real vault, git on the Mac reaches GitHub with GitHub CLI's
// sign-in: Git's proxy asks GitHub CLI for the github.com credential
// through the supervisor (cv/git/v1/git-credential). No real account is
// used: gh holds a made-up token, so GitHub itself rejects the clone,
// which proves the token came from GitHub CLI and left through the
// vault. The token never shows in Git's tab, git's output or the audit.
func TestGitUsesGitHubCLISignIn(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git on this Mac")
	}
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vgit"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "github-cli")
	h.InstallPlugin(vault, "git")
	ctx := context.Background()

	// Sources are added on demand: add GitHub CLI's (github.com is already
	// allowed by GitHub CLI, so no Touch ID).
	if _, err := h.Engine.PluginEvent(ctx, vault, "git", protocol.UIParams{Kind: protocol.UIClick, ID: "add-host-btn"}); err != nil {
		t.Fatal(err)
	}
	src, _ := protocol.NewStringValue("github-cli")
	if v, err := h.Engine.PluginEvent(ctx, vault, "git", protocol.UIParams{Kind: protocol.UISubmit, ID: "add-host",
		Values: map[string]protocol.UIValue{"add-source": src}}); err != nil || !strings.Contains(string(v), `"id":"host:github"`) {
		t.Fatalf("add GitHub CLI source: %v %s", err, trimLog(string(v)))
	}
	include := filepath.Join(h.Root, "exports", "git", vault+".gitconfig")
	deadline := time.Now().Add(30 * time.Second)
	for {
		if b, _ := os.ReadFile(include); strings.Contains(string(b), "github.com") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no exported gitconfig at %s", include)
		}
		time.Sleep(200 * time.Millisecond)
	}
	git := func(args ...string) string {
		cctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		c := exec.CommandContext(cctx, gitBin, append([]string{"-c", "include.path=" + include}, args...)...)
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + t.TempDir(), "GIT_TERMINAL_PROMPT=0", "GIT_CONFIG_NOSYSTEM=1"}
		out, _ := c.CombinedOutput()
		return string(out)
	}
	const repo = "https://github.com/octocat/Hello-World.git"

	// 1. Git has no hosts of its own: GitHub CLI brings github.com, and
	// while it is signed out Git says who to sign in with.
	out := git("ls-remote", repo)
	if !strings.Contains(out, "GitHub CLI is not signed in in this vault") {
		t.Fatalf("signed out: %s", out)
	}
	t.Logf("signed out: %s", firstLine(out))

	// 2. A made-up token in the vault's gh.
	fake := "gho_" + strings.Repeat("1", 36)
	machine := h.Hyper.machine(vault)
	tctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	for _, argv := range [][]string{
		{"gh", "config", "set", "-h", "github.com", "oauth_token", fake},
		{"gh", "config", "set", "-h", "github.com", "user", "octo-example"},
	} {
		if o, err := toolcheck.Run(tctx, machine, vault, argv); err != nil {
			t.Fatalf("plant a made-up token (%s): %v\n%s", argv[3], err, strings.ReplaceAll(o, fake, "[fake]"))
		}
	}

	// Git's Hosts tab names GitHub CLI as what signs in to github.com.
	// Git caches which plugin serves a host for 30 s, so ask fresh.
	var view string
	for end := time.Now().Add(60 * time.Second); ; {
		raw, err := h.Engine.PluginEvent(ctx, vault, "git", protocol.UIParams{Kind: protocol.UIOpen})
		view = string(raw)
		if err == nil && strings.Contains(view, "GitHub CLI") {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("Git's tab never named GitHub CLI:\n%s", trimLog(view))
		}
		time.Sleep(3 * time.Second)
	}
	if strings.Contains(view, fake) {
		t.Fatal("the token reached Git's tab")
	}

	// 3. git ls-remote: GitHub rejects the made-up token, so it came from
	// GitHub CLI and went out through the vault.
	out = git("ls-remote", repo)
	if !strings.Contains(out, "github.com rejected the vault's token") {
		entries, _ := h.Engine.Audit(vault, audit.Filter{})
		for _, e := range entries {
			raw, _ := json.Marshal(e)
			t.Logf("audit: %s", strings.ReplaceAll(string(raw), fake, "[fake]"))
		}
		t.Fatalf("made-up token: %s", out)
	}
	if strings.Contains(out, fake) {
		t.Fatal("the token reached git on the Mac")
	}
	t.Logf("made-up token, rejected by GitHub: %s", firstLine(out))

	// github.com's switch off: git on the Mac is no longer sent to the
	// vault for it (its insteadOf is gone from the include); on again, it is.
	toggle := func(on bool) {
		t.Helper()
		if _, err := h.Engine.PluginEvent(ctx, vault, "git", protocol.UIParams{Kind: protocol.UIToggle, ID: "host:github", On: &on}); err != nil {
			t.Fatal(err)
		}
	}
	toggle(false)
	if b, _ := os.ReadFile(include); strings.Contains(string(b), "github.com/") {
		t.Fatalf("github.com still routed with its switch off:\n%s", b)
	}
	toggle(true)
	if out := git("ls-remote", repo); !strings.Contains(out, "github.com rejected the vault's token") {
		t.Fatalf("after switching github.com back on: %s", out)
	}
	t.Logf("github.com switch: off drops it from git's config, on routes it through the vault again")

	// The relayed call is in the audit log, without the token.
	found := false
	for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && !found; {
		entries, err := h.Engine.Audit(vault, audit.Filter{})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(entries)
		if strings.Contains(string(raw), fake) {
			t.Fatal("the token reached the audit log")
		}
		for _, e := range entries {
			if e.Kind == "integration.call" && e.Plugin == "git" && e.Fields["to"] == "github-cli" && e.Fields["call"] == "cv/git/v1/git-credential" {
				found = true
			}
		}
		if !found {
			time.Sleep(500 * time.Millisecond)
		}
	}
	if !found {
		t.Fatal("no integration.call audit entry for git-credential")
	}
	h.Lock(vault)
	h.Destroy(vault)
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
