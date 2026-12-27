//go:build fakes

package githubcli_test

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// With "gh in Terminal" off, the vault serves gh's socket to no program,
// whatever it is and however often the vault is opened. With it on, the
// default, gh is served from the unlock on, also by a daemon that was
// started again.
func TestEngineSwitchClosesTheSocket(t *testing.T) {
	requireWasip1(t)
	rootDir := moduleRoot(t)
	dist := filepath.Join(t.TempDir(), "dist")
	cmd := exec.Command("make", "dist", "DIST="+dist)
	cmd.Dir = rootDir
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make dist: %v\n%s", err, b)
	}
	eng, root, approve := signedInVault(t, rootDir, dist)
	ctx := context.Background()

	sock := filepath.Join(root, "sockets", "prod", "github-cli", "api.sock")
	call := func() string {
		t.Helper()
		c := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", sock)
			},
		}}
		resp, err := c.Get("http://api.github.com/user")
		if err != nil {
			return err.Error()
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return string(b)
	}
	const served, off = inetfake.GitHubLogin, "gh in Terminal is switched off for vault prod"
	expect := func(when, want string) {
		t.Helper()
		if got := call(); !strings.Contains(got, want) {
			t.Fatalf("%s: %s", when, got)
		}
	}
	toggle := func(on bool) {
		t.Helper()
		if _, err := eng.PluginEvent(ctx, "prod", "github-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "gh-on-mac", On: &on}); err != nil {
			t.Fatal(err)
		}
	}
	relock := func() {
		t.Helper()
		if err := eng.Lock("prod"); err != nil {
			t.Fatal(err)
		}
		approve(1)
		if err := eng.Unlock(ctx, "prod", "unlock prod again", 0); err != nil {
			t.Fatal(err)
		}
	}

	expect("by default", served)
	restartDaemon(t, eng)
	expect("by a daemon that was started again", served)

	toggle(false)
	expect("switched off", off)
	restartDaemon(t, eng)
	expect("off, by a daemon that was started again", off)
	// The tab still works.
	if v, err := eng.PluginView(ctx, "prod", "github-cli"); err != nil || !strings.Contains(string(v), "Signed in to GitHub") {
		t.Fatalf("the tab while off: %s %v", v, err)
	}
	relock()
	expect("off, after an unlock", off)

	toggle(true)
	expect("switched on again", served)
	relock()
	expect("on, after an unlock", served)
}

// restartDaemon ends the plugin's daemon and waits until the vault has
// started it again.
func restartDaemon(t *testing.T, eng *engine.Engine) {
	t.Helper()
	pid := func() int {
		list, err := eng.Processes(context.Background(), "prod")
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range list.Processes {
			if p.Kind == engine.KindDaemon && p.Plugin == "github-cli" && p.State == engine.ProcRunning {
				return p.PID
			}
		}
		return 0
	}
	old := pid()
	if old <= 1 || old == os.Getpid() {
		t.Fatalf("no daemon to end (%d)", old)
	}
	if err := syscall.Kill(old, syscall.SIGKILL); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if now := pid(); now != 0 && now != old {
			time.Sleep(200 * time.Millisecond) // until it listens
			return
		}
	}
	t.Fatal("the daemon was not started again")
}
