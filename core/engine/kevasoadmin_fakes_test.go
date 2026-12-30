//go:build fakes

package engine_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	"github.com/dlebee/credential-vault/core/fakes/plugindist"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// kevasoAdminLab is an open vault with Kevaso Admin signed in to a cluster and
// its switch on.
type kevasoAdminLab struct {
	*harness
	home, dir string
	kev       *kevaso.Server
	kvoadm    *kevaso.Kvo
}

func newKevasoAdminLab(t *testing.T, opts ...func(*engine.Config)) *kevasoAdminLab {
	t.Helper()
	const address = "192.168.7.20"
	l := &kevasoAdminLab{home: t.TempDir()}
	t.Setenv("HOME", l.home)
	l.dir = filepath.Join(l.home, ".kevaso", "clusters", "home")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	l.kev, err = kevaso.Start(address)
	must(err)
	t.Cleanup(func() { _ = l.kev.Close() })

	bin := filepath.Join(t.TempDir(), "kvod")
	build := exec.Command("go", "build", "-tags", "fakes", "-o", bin, "./kvod")
	build.Dir = filepath.Join(repoRoot(t), "plugins", "kevaso-admin")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build kvod: %v\n%s", err, out)
	}
	dist := filepath.Join(t.TempDir(), "dist")
	must(plugindist.Build(repoRoot(t), "kevaso-admin", dist))

	l.harness = newHarness(t, append(opts, func(cfg *engine.Config) {
		cfg.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, l.kev.Addr())
		}
		cfg.DaemonFile = func(string, string, string) (string, error) { return bin, nil }
	})...)
	l.createAndUnlock()
	ctx := context.Background()
	plan, err := l.eng.Plan(ctx, installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kevaso-admin"},
		Folder: &releases.LocalFolder{Dir: dist},
	}, "prod", nil)
	must(err)
	l.approve(1)
	must(l.eng.Install(ctx, plan, installer.Choices{}, "Add Kevaso Admin to vault prod."))

	must(os.MkdirAll(l.dir, 0o700))
	ca := strings.ReplaceAll(strings.TrimSpace(string(l.kev.CA())), "\n", "\n    ")
	must(os.WriteFile(filepath.Join(l.dir, "cluster.yaml"), []byte("cluster: home\nserver: https://"+address+":6443\nca: |\n    "+ca+"\n"), 0o600))

	must(l.prompt.Script(promptfake.Answer{Value: []byte(l.kev.Invite("root", true))}))
	l.approve(1)
	line, err := protocol.NewStringValue(l.kev.Login(address + ":6443"))
	must(err)
	name, err := protocol.NewStringValue("home")
	must(err)
	_, err = l.eng.PluginEvent(ctx, "prod", "kevaso-admin", protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-admin-sign-in",
		Values: map[string]protocol.UIValue{"kevaso-admin-line": line, "kevaso-admin-name": name}})
	must(err)
	l.signedIn()
	l.approve(1)
	if got := l.eng.KevasoAdminHookup(ctx, "prod", "on", "home", l.dir); strings.Contains(got, `"error"`) {
		t.Fatal(got)
	}
	l.kvoadm, err = kevaso.OpenKvoadm(l.home, l.dir)
	must(err)
	if code := l.get(); code != http.StatusOK {
		t.Fatalf("switched on: %d", code)
	}
	return l
}

func (l *kevasoAdminLab) signedIn() {
	l.t.Helper()
	if !within(10*time.Second, func() bool {
		return strings.Contains(l.eng.DaemonCall("prod", "kevaso-admin", "kvod", "status", nil), `"user":"root"`)
	}) {
		l.t.Fatal("not signed in")
	}
}

// get is a request to the socket the switch opened.
func (l *kevasoAdminLab) get() int {
	l.t.Helper()
	resp, err := l.kvoadm.Get("/admin/users")
	if err != nil {
		l.t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// refusedAfterReconcile gives a reconcile, which tells the daemon beside it,
// the time to switch on what it should not.
func (l *kevasoAdminLab) refusedAfterReconcile(why string) {
	l.t.Helper()
	l.eng.Reconcile()
	if !within(5*time.Second, func() bool { return l.get() == http.StatusForbidden }) {
		l.t.Fatalf("%s: still served", why)
	}
	for end := time.Now().Add(time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if code := l.get(); code != http.StatusForbidden {
			l.t.Fatalf("%s: %d", why, code)
		}
	}
}

// A daemon that did not hear "off" is told again.
func TestKevasoAdminOffIsToldUntilTaken(t *testing.T) {
	l := newKevasoAdminLab(t)
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	if got := l.eng.KevasoAdminHookup(ended, "prod", "off", "home", ""); !strings.Contains(got, `"error"`) {
		t.Fatalf("the daemon was told: %s", got)
	}
	if code := l.get(); code != http.StatusOK {
		t.Fatalf("the daemon is off already, so this proves nothing: %d", code)
	}
	l.refusedAfterReconcile("switched off")
}

// A sign-out ends the switch when nothing looks at the tab before the same
// cluster is signed in to again.
func TestKevasoAdminSignOutEndsTheSwitch(t *testing.T) {
	l := newKevasoAdminLab(t)
	call := func(method string, params any) {
		t.Helper()
		if got := l.eng.DaemonCall("prod", "kevaso-admin", "kvod", method, params); strings.Contains(got, `"error"`) {
			t.Fatalf("%s: %s", method, got)
		}
	}
	call("signOut", map[string]string{"name": "home"})
	call("prepare", map[string]string{"line": l.kev.Login("192.168.7.20:6443"), "name": "home"})
	l.secret(l.kev.Invite("root", true))
	l.signedIn()
	l.refusedAfterReconcile("signed in again")
}

// secret gives the daemon an invite code, without the tab.
func (l *kevasoAdminLab) secret(code string) {
	l.t.Helper()
	l.guestMu.Lock()
	sup := l.guestSups["prod"]
	l.guestMu.Unlock()
	path, err := sup.ChannelSocket("kevaso-admin", "kvod", "secret")
	if err != nil {
		l.t.Fatal(err)
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(code))), code...))
	if raw, _ := io.ReadAll(c); string(raw) != "ok\n" {
		l.t.Fatalf("the code was not taken: %q", raw)
	}
}

// A lock that hangs does not keep kvoadm's file there, nor its record.
func TestKevasoAdminIsOffWhenALockHangs(t *testing.T) {
	release := make(chan struct{})
	free := sync.OnceFunc(func() { close(release) })
	l := newKevasoAdminLab(t, func(cfg *engine.Config) {
		cfg.Hypervisor = &stuckClose{inner: cfg.Hypervisor, release: release}
	})
	defer free()
	locked := make(chan error, 1)
	go func() { locked <- l.eng.Lock("prod") }()
	left := func() (files []string) {
		for _, p := range []string{filepath.Join(l.home, ".kevaso", "clusters.d", "*"), filepath.Join(l.root, "kevaso-admin", "*")} {
			f, _ := filepath.Glob(p)
			files = append(files, f...)
		}
		return
	}
	if !within(engine.CloseLimit/2, func() bool { return len(left()) == 0 && l.get() == http.StatusServiceUnavailable }) {
		t.Fatalf("left: %v", left())
	}
	select {
	case <-locked:
		t.Fatal("the lock finished: nothing hung, so this proves nothing")
	default:
	}
	free()
	if err := <-locked; err != nil {
		t.Fatal(err)
	}
}
