//go:build !windows

package engine

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestWranglerHookup(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	appr := &stubApprover{result: biometric.Cancelled}
	e := &Engine{root: filepath.Join(home, ".cv"), approver: appr}
	for vault, port := range map[string]string{"dev": "4101", "prod": "4102"} {
		dir := filepath.Join(e.root, "channels", vault, "cloudflare", "api")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "port"), []byte(port+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rc := filepath.Join(home, ".zshrc")
	const before = "export MINE=1"
	if err := os.WriteFile(rc, []byte(before), 0o644); err != nil {
		t.Fatal(err)
	}
	hold := "cv-vault-" + strings.Repeat("a", 64)
	m := &manifest.Manifest{ID: "cloudflare", Repository: manifest.OfficialRepository}
	call := func(vault, op, token string) string {
		t.Helper()
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op, "token": token})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), vault, "cloudflare", m, r)
		return string(raw)
	}
	// What a new Terminal window has.
	terminal := func(env ...string) string {
		t.Helper()
		c := exec.Command("/bin/zsh", "-i", "-c", `echo "$CLOUDFLARE_API_BASE_URL $CLOUDFLARE_API_TOKEN"`)
		c.Env = append([]string{"HOME=" + home, "PATH=/usr/bin:/bin"}, env...)
		out, err := c.Output()
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(out))
	}
	if _, err := os.Stat("/bin/zsh"); err != nil {
		t.Skip("no zsh")
	}

	if got := call("dev", "get", ""); !strings.Contains(got, `"state":"off"`) || !strings.Contains(got, `"file":"~/.zshrc"`) {
		t.Fatalf("get %s", got)
	}
	if got := call("dev", "on", hold); !strings.Contains(got, "not approved") || terminal() != "" {
		t.Fatalf("on without approval %s", got)
	}
	appr.result = biometric.Approved
	asked := len(appr.reqs)
	for _, bad := range []string{"", "cv-vault-x", hold + "'; rm -rf ~", hold + "\n"} {
		if got := call("dev", "on", bad); !strings.Contains(got, "invalid") || len(appr.reqs) != asked {
			t.Fatalf("token %q: %s", bad, got)
		}
	}
	if got := call("none", "on", hold); !strings.Contains(got, "no address for wrangler") {
		t.Fatalf("a vault without a channel: %s", got)
	}
	if got := call("dev", "on", hold); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on %s", got)
	}
	if r := appr.reqs[len(appr.reqs)-1].Reason; !strings.Contains(r, "wrangler on this Mac") || !strings.Contains(r, "~/.zshrc") {
		t.Fatalf("reason %q", r)
	}
	if got := terminal(); got != "http://127.0.0.1:4101/client/v4 "+hold {
		t.Fatalf("a new terminal has %q", got)
	}
	if raw, _ := os.ReadFile(rc); strings.Contains(string(raw), hold) {
		t.Fatal("the placeholder is in ~/.zshrc")
	}
	if fi, err := os.Stat(filepath.Join(e.root, "wrangler", "env.sh")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("env.sh %v %v", fi, err)
	}
	// The person's own sign-in for one terminal wins.
	for _, own := range []string{"CLOUDFLARE_API_TOKEN=mine", "CLOUDFLARE_API_KEY=mine"} {
		if got := terminal(own); strings.Contains(got, "127.0.0.1") {
			t.Errorf("%s: %q", own, got)
		}
	}
	// One vault at a time; a shell in a shell follows.
	other := "cv-vault-" + strings.Repeat("b", 64)
	if got := call("prod", "get", ""); !strings.Contains(got, `"state":"other"`) || !strings.Contains(got, `"vault":"dev"`) {
		t.Fatalf("other %s", got)
	}
	if got := call("prod", "off", ""); !strings.Contains(got, `"state":"other"`) {
		t.Fatalf("off from another vault %s", got)
	}
	if got := call("prod", "on", other); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("move %s", got)
	}
	if got := terminal("CLOUDFLARE_API_TOKEN=" + hold); got != "http://127.0.0.1:4102/client/v4 "+other {
		t.Fatalf("after the move: %q", got)
	}
	// Removing another vault changes nothing; removing this one ends it.
	if err := e.wranglerHookupDrop(context.Background(), "dev"); err != nil || e.wranglerVault() != "prod" {
		t.Fatalf("drop dev: %v", err)
	}
	if err := e.wranglerHookupDrop(context.Background(), "prod"); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(rc); string(raw) != before {
		t.Fatalf("~/.zshrc is %q", raw)
	}
	if _, err := os.Stat(e.wranglerDir()); err == nil {
		t.Fatal("the settings are still there")
	}
	m.Repository = "github.com/example/cloudflare"
	if got := call("dev", "on", hold); !strings.Contains(got, "has no Mac hookup") {
		t.Fatalf("unofficial %s", got)
	}
}
