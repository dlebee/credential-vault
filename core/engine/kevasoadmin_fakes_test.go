//go:build fakes

package engine_test

import (
	"context"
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

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	"github.com/dlebee/credential-vault/core/fakes/plugindist"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// kevasoAdminLab is an open vault with Kevaso Admin signed in to a cluster and
// its switch on.
type kevasoAdminLab struct {
	*harness
	home, dir string
	logins    int
	kev       *kevaso.Server
	box       *kevaso.Machine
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

	l.box, err = kevaso.StartMachine(l.kev, address)
	must(err)
	t.Cleanup(func() { _ = l.box.Close() })

	bins, dists := map[string]string{}, map[string]string{}
	for plugin, daemon := range map[string]string{"kevaso-admin": "kvod", "ssh": "agent"} {
		bins[plugin] = filepath.Join(t.TempDir(), daemon)
		build := exec.Command("go", "build", "-tags", "fakes", "-o", bins[plugin], "./"+daemon)
		build.Dir = filepath.Join(repoRoot(t), "plugins", plugin)
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", daemon, err, out)
		}
		dists[plugin] = filepath.Join(t.TempDir(), "dist")
		must(plugindist.Build(repoRoot(t), plugin, dists[plugin]))
	}

	tools, err := kevaso.Releases()
	must(err)
	t.Cleanup(tools.Close)
	l.harness = newHarness(t, append(opts, func(cfg *engine.Config) {
		cfg.DialContext = func(ctx context.Context, network, to string) (net.Conn, error) {
			at := l.kev.Addr()
			if strings.HasSuffix(to, ":22") {
				at = l.box.Addr()
			}
			return (&net.Dialer{}).DialContext(ctx, network, at)
		}
		cfg.DaemonFile = func(plugin, _, _ string) (string, error) { return bins[plugin], nil }
		cfg.Sources = &toolsrc.Resolver{GitHubAPI: tools.URL, Client: tools.Client()}
	})...)
	l.createAndUnlock()
	ctx := context.Background()
	for _, plugin := range []string{"ssh", "kevaso-admin"} {
		plan, err := l.eng.Plan(ctx, installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + plugin},
			Folder: &releases.LocalFolder{Dir: dists[plugin]},
		}, "prod", nil)
		must(err)
		l.approve(1)
		must(l.eng.Install(ctx, plan, installer.Choices{}, "Add "+plugin+" to vault prod."))
	}
	l.submit("ssh", "ssh-make", map[string]string{"ssh-make-name": "work"})

	must(os.MkdirAll(l.dir, 0o700))
	ca := strings.ReplaceAll(strings.TrimSpace(string(l.kev.CA())), "\n", "\n    ")
	must(os.WriteFile(filepath.Join(l.dir, "cluster.yaml"), []byte("cluster: home\nserver: https://"+address+":6443\nca: |\n    "+ca+"\n"), 0o600))

	l.signIn()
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

func (l *kevasoAdminLab) submit(plugin, form string, values map[string]string) {
	l.t.Helper()
	ev := protocol.UIParams{Kind: protocol.UISubmit, ID: form, Values: map[string]protocol.UIValue{}}
	for k, s := range values {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			l.t.Fatal(err)
		}
		ev.Values[k] = v
	}
	if v, err := l.eng.PluginEvent(context.Background(), "prod", plugin, ev); err != nil || strings.Contains(string(v), `"level":"error"`) {
		l.t.Fatalf("%v %s", err, v)
	}
}

func (l *kevasoAdminLab) signIn() {
	l.t.Helper()
	l.approve(1)
	l.submit("kevaso-admin", "kevaso-admin-ssh", map[string]string{"kevaso-admin-ssh-address": "192.168.7.20", "kevaso-admin-ssh-key": "work", "kevaso-admin-ssh-name": "home"})
	if !within(10*time.Second, func() bool {
		return strings.Contains(l.eng.DaemonCall("prod", "kevaso-admin", "kvod", "status", nil), `"user":"credential-vault-`)
	}) {
		l.t.Fatal("not signed in")
	}
	// The tab hears of it too, and looks at the switch: that is over before a
	// test goes on.
	if !within(10*time.Second, func() bool {
		done, err := l.eng.Audit("prod", audit.Filter{Kind: "kevaso.ssh.done"})
		return err == nil && len(done) > l.logins
	}) {
		l.t.Fatal("the end of the sign-in was not told")
	}
	l.logins++
	time.Sleep(300 * time.Millisecond)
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
	l.signIn()
	l.refusedAfterReconcile("signed in again")
}

// signInAnd signs in to home again, does something when the daemon is all but
// done, and waits for the app to have undone it.
func (l *kevasoAdminLab) signInAnd(then func()) {
	l.t.Helper()
	l.box.Set(func(m *kevaso.MachineState) { m.OnReplace = then })
	defer l.box.Set(func(m *kevaso.MachineState) { m.OnReplace = nil })
	l.approve(1)
	l.submit("kevaso-admin", "kevaso-admin-ssh", map[string]string{"kevaso-admin-ssh-address": "192.168.7.20", "kevaso-admin-ssh-key": "work", "kevaso-admin-ssh-name": "home"})
	if !within(10*time.Second, func() bool {
		over, err := l.eng.Audit("prod", audit.Filter{Kind: "kevaso.ssh.failed"})
		return err == nil && len(over) == 1
	}) {
		l.t.Fatal("the sign-in was not given up")
	}
}

func (l *kevasoAdminLab) tab() string {
	l.t.Helper()
	v, err := l.eng.PluginView(context.Background(), "prod", "kevaso-admin")
	if err != nil {
		l.t.Fatal(err)
	}
	return string(v)
}

// A sign-in that must end again and does not is no good sign-in: the tab says
// so, and the switch is off for that cluster.
func TestKevasoAdminSignInThatDoesNotEnd(t *testing.T) {
	l := newKevasoAdminLab(t)
	var records string
	l.signInAnd(func() {
		if err := l.eng.Block("prod", "192.168.7.20:6443"); err != nil {
			t.Error(err)
		}
		files, _ := filepath.Glob(filepath.Join(l.guestDirs["prod"], "data", "*", "*", "clusters"))
		if len(files) != 1 {
			t.Errorf("the records: %v", files)
			return
		}
		records = files[0]
		if err := os.Chmod(records, 0o500); err != nil {
			t.Error(err)
		}
	})
	defer func() { _ = os.Chmod(records, 0o700) }()
	if !within(10*time.Second, func() bool { return strings.Contains(l.tab(), "the sign-in could not be ended. Sign out of home here") }) {
		t.Fatalf("the tab: %s", l.tab())
	}
	l.refusedAfterReconcile("a sign-in that did not end")
}

// A sign-in that goes well just after the app gave up on it ends too.
func TestKevasoAdminSignInAfterItsTime(t *testing.T) {
	l := newKevasoAdminLab(t)
	l.signInAnd(func() { l.eng.KevasoSSHGiveUp("prod") })
	if !within(10*time.Second, func() bool {
		return !strings.Contains(l.eng.DaemonCall("prod", "kevaso-admin", "kvod", "status", nil), `"user":"credential-vault-`)
	}) {
		t.Fatal("still signed in")
	}
	if !within(5*time.Second, func() bool {
		return strings.Contains(l.tab(), "could not be kept open, so this vault signed out of it again")
	}) {
		t.Fatalf("the tab: %s", l.tab())
	}
	l.refusedAfterReconcile("given up")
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
