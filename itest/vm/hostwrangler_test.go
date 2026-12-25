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

	"github.com/dlebee/credential-vault/spec/protocol"
)

// The Mac's wrangler goes through a vault with the settings the Wrangler
// tab's switch writes. CV_WRANGLER names the wrangler to run. No real account
// is used: the vault has no sign-in, and a made-up token of the caller's own
// is rejected by Cloudflare itself, which proves the request left through the
// vault. The sign-in stops at the code.
func TestHostWranglerThroughVault(t *testing.T) {
	bin := os.Getenv("CV_WRANGLER")
	if bin == "" {
		t.Skip("CV_WRANGLER is not set")
	}
	if out, err := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", "wrangler"), "dist").CombinedOutput(); err != nil {
		t.Fatalf("make wrangler dist: %v\n%s", err, out)
	}
	home := t.TempDir()
	t.Setenv("HOME", home) // the switch edits ~/.zshrc
	h := NewHarness(t)
	const vault = "vwr"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "wrangler")

	// Cloudflare gives this vault a real code, with the scopes asked for. No
	// one approves it.
	click := func(id string) string {
		t.Helper()
		view, err := h.Engine.PluginEvent(context.Background(), vault, "wrangler", protocol.UIParams{Kind: protocol.UIClick, ID: id})
		if err != nil {
			t.Fatal(err)
		}
		return string(view)
	}
	if v := click("wrangler-sign-in"); !strings.Contains(v, "https://dash.cloudflare.com/oauth2/device/verify?user_code=") {
		t.Fatalf("no code: %s", v)
	}
	if v := click("wrangler-cancel"); strings.Contains(v, "deviceCode") {
		t.Fatalf("cancelled: %s", v)
	}

	h.Approve(1)
	on := true
	view, err := h.Engine.PluginEvent(context.Background(), vault, "wrangler", protocol.UIParams{Kind: protocol.UIToggle, ID: "wrangler-terminal", On: &on})
	if err != nil || strings.Contains(string(view), `"level":"error"`) {
		t.Fatalf("switch on: %v %s", err, view)
	}
	wrangler := func(before string) string {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		// A new terminal: only ~/.zshrc says where to go.
		c := exec.CommandContext(ctx, "/bin/zsh", "-i", "-c", before+`"$W" whoami`)
		c.Dir = home
		c.Env = []string{"HOME=" + home, "PATH=" + os.Getenv("PATH"), "W=" + bin, "XDG_CONFIG_HOME=" + home,
			"CI=1", "NO_COLOR=1", "WRANGLER_SEND_METRICS=false"}
		out, _ := c.CombinedOutput()
		return string(out)
	}
	expect := func(what, before, want string) {
		t.Helper()
		var out string
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(time.Second) {
			if out = wrangler(before); strings.Contains(out, want) {
				t.Logf("%s: %s", what, trimLog(strings.TrimSpace(out)))
				return
			}
		}
		t.Fatalf("%s: no %q in\n%s", what, want, out)
	}
	expect("signed out", "", "not signed in to Cloudflare in vault "+vault)
	expect("a made-up token, answered by Cloudflare", "CLOUDFLARE_API_TOKEN="+strings.Repeat("x", 40)+" ", "Invalid")
	h.Lock(vault)
	expect("locked", "", "vault "+vault+" is locked")
	h.Unlock(vault, "unlock "+vault+" again")
	expect("unlocked again", "", "not signed in to Cloudflare in vault "+vault)
	h.Lock(vault)
	h.Destroy(vault)
	if _, err := os.Lstat(filepath.Join(home, ".zshrc")); err == nil {
		t.Error("destroying the vault left the switch on")
	}
}
