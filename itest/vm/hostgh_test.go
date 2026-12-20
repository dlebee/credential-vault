//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/toolcheck"
)

// gh on the Mac uses an open vault's GitHub sign-in through the exported
// GH_CONFIG_DIR: config.yml points gh at the github-cli api channel,
// hosts.yml holds only a placeholder, and the vault's proxy adds the real
// token. The Mac's own gh (Homebrew) is the client. No real account is
// used: the vault first has no sign-in, then a made-up token that GitHub
// itself rejects, which proves the request reached GitHub from the vault.
// Locked, gh gets "vault … is locked" at once.
func TestHostGhThroughVault(t *testing.T) {
	ghBin, err := exec.LookPath("gh")
	if err != nil {
		t.Skip("no gh on this Mac")
	}
	cmd := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", "github-cli"), "dist")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make github-cli dist: %v\n%s", err, out)
	}
	h := NewHarness(t)
	vault := "vgh"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "github-cli")

	dir := filepath.Join(h.Root, "exports", "github-cli", "gh", vault)
	var config, hosts []byte
	deadline := time.Now().Add(30 * time.Second)
	for {
		config, _ = os.ReadFile(filepath.Join(dir, "config.yml"))
		hosts, _ = os.ReadFile(filepath.Join(dir, "hosts.yml"))
		if len(config) > 0 && len(hosts) > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no exported gh config in %s", dir)
		}
		time.Sleep(200 * time.Millisecond)
	}
	sock := filepath.Join(h.Root, "sockets", vault, "github-cli", "api.sock")
	if !strings.Contains(string(config), "http_unix_socket: \""+sock+"\"") {
		t.Fatalf("config.yml does not name the channel %s:\n%s", sock, config)
	}
	if !strings.Contains(string(hosts), "oauth_token: cv-vault-placeholder") {
		t.Fatalf("hosts.yml:\n%s", hosts)
	}
	if fi, err := os.Stat(sock); err != nil || fi.Mode()&0o077 != 0 {
		t.Fatalf("api socket %s: %v %v", sock, fi, err)
	}

	gh := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, ghBin, args...)
		c.Env = []string{
			"PATH=/usr/bin:/bin",
			"HOME=" + t.TempDir(),
			"GH_CONFIG_DIR=" + dir,
			"GH_NO_UPDATE_NOTIFIER=1",
			"GH_PROMPT_DISABLED=1",
			"NO_COLOR=1",
		}
		out, err := c.CombinedOutput()
		return string(out), err
	}

	// 1. No sign-in in the vault: the vault's proxy answers, by name.
	start := time.Now()
	out, err := gh("api", "/user")
	if err == nil || !strings.Contains(out, "not signed in to GitHub in vault "+vault) {
		t.Fatalf("signed out: err=%v\n%s", err, out)
	}
	t.Logf("signed out (%s): %s", time.Since(start).Round(time.Millisecond), strings.TrimSpace(out))
	out, _ = gh("auth", "status")
	t.Logf("gh auth status, signed out: %s", strings.TrimSpace(out))

	// 2. A made-up token in the vault's gh: GitHub itself rejects it, so the
	// request went Mac -> channel -> vault proxy -> egress -> api.github.com.
	fake := "gho_" + strings.Repeat("0", 36)
	machine := h.Hyper.machine(vault)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	// The guest runs installed tools only, so gh itself writes the
	// made-up token into the vault's shared home (~/.config/gh).
	for _, argv := range [][]string{
		{"gh", "config", "set", "-h", "github.com", "oauth_token", fake},
		{"gh", "config", "set", "-h", "github.com", "user", "octo-example"},
	} {
		if o, err := toolcheck.Run(ctx, machine, vault, argv); err != nil {
			t.Fatalf("plant a made-up token in the vault (%s): %v\n%s", argv[3], err, strings.ReplaceAll(o, fake, "[fake]"))
		}
	}
	out, err = gh("api", "/user")
	if err == nil || !strings.Contains(out, "Bad credentials") {
		t.Fatalf("made-up token: err=%v\n%s", err, out)
	}
	if strings.Contains(out, fake) {
		t.Fatal("the vault's token reached the Mac")
	}
	t.Logf("made-up token, answered by GitHub: %s", strings.TrimSpace(out))

	// 3. Locked: a clear message, quickly.
	h.Lock(vault)
	start = time.Now()
	out, err = gh("api", "/user")
	took := time.Since(start)
	if err == nil || !strings.Contains(out, "vault "+vault+" is locked") {
		t.Fatalf("locked: err=%v\n%s", err, out)
	}
	if took > 10*time.Second {
		t.Fatalf("locked answer took %s", took)
	}
	t.Logf("locked (%s): %s", took.Round(time.Millisecond), strings.TrimSpace(out))

	// 4. Unlocked again: the same socket reaches the vault again.
	h.Unlock(vault, "unlock "+vault+" again")
	deadline = time.Now().Add(60 * time.Second)
	for {
		out, err = gh("api", "/user")
		if strings.Contains(out, "Bad credentials") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after unlock: err=%v\n%s", err, out)
		}
		time.Sleep(time.Second)
	}
	t.Logf("unlocked again: GitHub answers through the vault")
	h.Lock(vault)

	h.Destroy(vault)
}
