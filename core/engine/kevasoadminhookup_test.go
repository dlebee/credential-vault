package engine

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// kevasoAdminRig is an app with vaults that are signed in to clusters.
type kevasoAdminRig struct {
	*kevasoRig
	cas  map[string]string // of every vault
	told switchWord        // what the daemon heard last
	late func()            // while the person looks at the approval
	shut bool              // the vault locked

	servers []string // what the daemon says of a cluster
	cert    string
}

func newKevasoAdminRig(t *testing.T) *kevasoAdminRig {
	r := &kevasoAdminRig{kevasoRig: newKevasoRig(t), cas: map[string]string{}}
	r.cas["home"] = r.folder("home", "home", "one")
	r.cas["lab"] = r.folder("lab", "lab", "two")
	return r
}

// dir is a cluster folder of kvoadm.
func (r *kevasoAdminRig) dir(folder string) string {
	return filepath.Join(r.home, ".kevaso", "clusters", folder)
}

// folder makes one, and returns its CA's fingerprint.
func (r *kevasoAdminRig) folder(folder, cluster string, cas ...string) string {
	r.t.Helper()
	text := ""
	for _, ca := range cas {
		text += string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(ca)}))
	}
	raw, _ := yaml.Marshal(map[string]any{"cluster": cluster, "ca": text, "servers": []string{"192.0.2.1"}})
	if err := hookupWrite(filepath.Join(r.dir(folder), "cluster.yaml"), raw); err != nil {
		r.t.Fatal(err)
	}
	if len(cas) == 0 {
		return ""
	}
	return fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(cas[0])))
}

func (r *kevasoAdminRig) call(vault, op, cluster, dir string) string {
	r.t.Helper()
	req, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", nil)
	if err != nil {
		r.t.Fatal(err)
	}
	raw, _ := r.e.kevasoAdminMacHookup(vault, r.home, macHookupParams{Op: op, Cluster: cluster, Dir: dir}, req, kevasoAdminVault{
		approve: func(reason string) error {
			r.asks = append(r.asks, reason)
			if r.late != nil {
				r.late()
			}
			if !r.yes {
				return errors.New("not approved")
			}
			return nil
		},
		cas:   func() (map[string]string, error) { return maps.Clone(r.cas), nil },
		about: func(string) ([]string, string, error) { return slices.Clone(r.servers), r.cert, nil },
		tell: func(w switchWord) (bool, error) {
			if r.deaf {
				return false, errors.New("no answer")
			}
			r.told = w
			return w.On, nil
		},
		open: func() bool { return !r.shut },
	})
	return string(raw)
}

// must checks which clusters are on, in the answer and for the daemon.
func (r *kevasoAdminRig) must(answer string, clusters ...string) {
	r.t.Helper()
	var got struct {
		Result struct{ On map[string]string }
	}
	if err := json.Unmarshal([]byte(answer), &got); err != nil || strings.Contains(answer, `"error"`) {
		r.t.Fatal(answer)
	}
	want := map[string]string{}
	for _, c := range clusters {
		want[c] = r.cas[c]
	}
	if len(got.Result.On) != len(clusters) || r.told.On != (len(clusters) > 0) || !maps.Equal(r.told.Clusters, want) {
		r.t.Fatalf("want %v: %s, the daemon heard %+v", clusters, answer, r.told)
	}
}

func (r *kevasoAdminRig) refused(answer, why string) {
	r.t.Helper()
	if !strings.Contains(answer, `"error"`) || !strings.Contains(answer, why) {
		r.t.Fatalf("want %q: %s", why, answer)
	}
}

// file is what kvoadm reads: nil when it is not there.
func (r *kevasoAdminRig) file(vault string) map[string]kvoadmCluster {
	r.t.Helper()
	raw, err := os.ReadFile(kevasoAdminFile(r.home, vault))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	var f kvoadmClusters
	if err != nil || yaml.Unmarshal(raw, &f) != nil {
		r.t.Fatalf("%v\n%s", err, raw)
	}
	return f.Clusters
}

func (r *kevasoAdminRig) gone(vault string) {
	r.t.Helper()
	if _, err := os.Lstat(r.e.kevasoAdminRecordPath(vault)); r.file(vault) != nil || err == nil || r.e.kevasoAdminOn[vault] != nil {
		r.t.Fatalf("still there: %v, record %v", r.file(vault), err)
	}
}

func TestKevasoAdminHookup(t *testing.T) {
	r := newKevasoAdminRig(t)
	local := filepath.Join(r.dir("home"), "local.yaml")
	if err := hookupWrite(local, []byte("certificate: admin.crt\n")); err != nil {
		t.Fatal(err)
	}
	r.must(r.call("work", "get", "", ""))
	r.yes = false
	r.refused(r.call("work", "on", "home", filepath.FromSlash("~/.kevaso/clusters/home")), "not approved")
	r.gone("work")
	r.yes = true

	r.must(r.call("work", "on", "home", "~/.kevaso/clusters/home"), "home")
	for _, want := range []string{"cluster home", "vault work until the vault locks", `"~/.kevaso/clusters/home"`, "Any program you run", "clusters.d/credential-vault-work.yaml"} {
		if q := r.asks[len(r.asks)-1]; !strings.Contains(q, want) {
			t.Errorf("the approval does not say %q: %s", want, q)
		}
	}
	socket := filepath.Join(r.e.root, "sockets", "work", "kevaso-admin", "kvoadm.sock")
	if f := r.file("work"); len(f) != 1 || f["home"] != (kvoadmCluster{r.dir("home"), r.cas["home"], kvoadmProxy{socket, "home"}}) {
		t.Fatalf("%+v", f)
	}
	if fi, err := os.Stat(kevasoAdminFile(r.home, "work")); err != nil || runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}

	// The same again asks nothing. Another cluster, or folder, does.
	asked := len(r.asks)
	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	r.must(r.call("work", "get", "", ""), "home")
	if len(r.asks) != asked {
		t.Fatal(r.asks[asked:])
	}
	r.must(r.call("work", "on", "lab", r.dir("lab")), "home", "lab")
	r.folder("moved", "home", "one")
	r.must(r.call("work", "on", "home", r.dir("moved")), "home", "lab")
	if len(r.asks) != asked+2 || r.file("work")["home"].Dir != r.dir("moved") {
		t.Fatalf("%v %+v", r.asks[asked:], r.file("work"))
	}
	r.must(r.call("work", "off", "home", ""), "lab")
	if f := r.file("work"); len(f) != 1 || f["lab"].Proxy.Cluster != "lab" {
		t.Fatalf("%+v", f)
	}
	r.must(r.call("work", "off", "lab", ""))
	r.gone("work")
	if raw, _ := os.ReadFile(local); string(raw) != "certificate: admin.crt\n" {
		t.Fatalf("the person's file changed: %s", raw)
	}
}

func TestKevasoAdminFolders(t *testing.T) {
	r := newKevasoAdminRig(t)
	r.folder("two", "home", "one", "other")
	r.folder("none", "home")
	r.folder("unnamed", "", "one")
	r.folder("odd", "../x", "one")
	if err := os.MkdirAll(filepath.Join(r.dir("dir"), "cluster.yaml"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := hookupWrite(filepath.Join(r.dir("big"), "cluster.yaml"), []byte(strings.Repeat("#", kevasoAdminMaxYAML+1))); err != nil {
		t.Fatal(err)
	}
	r.folder(strings.Repeat("long/", 50), "home", "one")
	for folder, why := range map[string]string{
		"":                                 "full path",
		".kevaso/clusters/home":            "full path",
		r.dir("ho\nme"):                    "full path",
		r.dir("home\u202e"):                "full path",
		r.dir(`home" and more "`):          "full path",
		r.dir("missing"):                   "no cluster.yaml",
		r.dir("dir"):                       "no cluster.yaml",
		r.dir("big"):                       "no cluster.yaml",
		r.dir("two"):                       "no CA",
		r.dir("none"):                      "no CA",
		r.dir("unnamed"):                   "no cluster name",
		r.dir("odd"):                       "no cluster name",
		r.dir("lab"):                       "another cluster's folder",
		r.dir(strings.Repeat("long/", 50)): "too long",
		"/" + strings.Repeat("a", 1<<10):   "invalid",
	} {
		r.refused(r.call("work", "on", "home", folder), why)
	}
	for _, name := range []string{"", "../x", "a/b", "A", "a\nb"} {
		r.refused(r.call("work", "on", name, r.dir("home")), "invalid")
		r.refused(r.call("work", "off", name, ""), "invalid")
	}
	r.refused(r.call("work", "on", "eu", r.dir("home")), "sign in to the cluster first")
	r.refused(r.call("work", "sync", "home", ""), "get, on or off")
	if len(r.asks) != 0 {
		t.Fatalf("asked for what is refused: %v", r.asks)
	}

	// One folder has one proxy, by any name for it, and in any vault.
	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	link := filepath.Join(r.home, "link")
	if err := os.Symlink(r.dir("home"), link); err != nil {
		t.Skip(err)
	}
	r.refused(r.call("play", "on", "home", link), "vault work")
	r.cas["again"] = r.cas["home"]
	r.refused(r.call("work", "on", "again", link), "switch that off first")
	r.folder("copy", "home", "one")
	r.refused(r.call("work", "on", "again", r.dir("copy")), "switch that off first") // the same name twice in one file

	// A file of another app's is left alone.
	other := []byte("clusters:\n  home:\n    dir: /x\n    ca: sha256:0\n    proxy:\n      socket: /elsewhere/kvoadm.sock\n      cluster: home\n")
	if err := hookupWrite(kevasoAdminFile(r.home, "play"), other); err != nil {
		t.Fatal(err)
	}
	r.refused(r.call("play", "on", "lab", r.dir("lab")), "not this app's")
	if err := r.e.kevasoAdminHookupDrop("play"); err != nil || r.file("play") == nil {
		t.Fatalf("%v %v", err, r.file("play"))
	}
}

// A cluster that kvoadm has no folder for gets one, with what the vault signed
// in to. Nothing is made before the approval, and never over what is there.
func TestKevasoAdminMakesTheFolder(t *testing.T) {
	r := newKevasoAdminRig(t)
	pemOf := func(ca string) string {
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte(ca)}))
	}
	file := filepath.Join(r.dir("new"), "cluster.yaml")
	r.cas["new"] = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte("three")))
	r.servers, r.cert = []string{"192.0.2.7:6443", "[2001:db8::1]:6443"}, pemOf("three")

	r.yes = false
	r.refused(r.call("work", "on", "new", "~/.kevaso/clusters/new"), "not approved")
	if _, err := os.Lstat(r.dir("new")); err == nil {
		t.Fatal("made without an approval")
	}
	r.yes = true
	r.refused(r.call("work", "on", "new", r.dir("elsewhere")), "no cluster.yaml") // only where kvoadm looks
	for why, bad := range map[string]func(){
		"no cluster.yaml": func() { r.cert = pemOf("other") },
		"cannot be used":  func() { r.servers = []string{"192.0.2.7:6443/x"} },
	} {
		servers, cert := r.servers, r.cert
		bad()
		r.refused(r.call("work", "on", "new", "~/.kevaso/clusters/new"), why)
		r.servers, r.cert = servers, cert
	}

	r.must(r.call("work", "on", "new", "~/.kevaso/clusters/new"), "new")
	raw, err := os.ReadFile(file)
	var got struct{ Cluster, Server, CA string }
	if err != nil || yaml.Unmarshal(raw, &got) != nil || got.Cluster != "new" || got.Server != "https://192.0.2.7:6443,https://[2001:db8::1]:6443" || got.CA != pemOf("three") {
		t.Fatalf("%v %s", err, raw)
	}
	if c := r.file("work")["new"]; c.Dir != r.dir("new") || c.CA != r.cas["new"] {
		t.Fatalf("%+v", c)
	}

	// What kvoadm adds stays, and it goes on again as any folder.
	more := append(raw, "hosts: {}\n"...)
	if err := os.WriteFile(file, more, 0o600); err != nil {
		t.Fatal(err)
	}
	r.must(r.call("work", "off", "new", ""))
	r.must(r.call("work", "on", "new", "~/.kevaso/clusters/new"), "new")
	if now, _ := os.ReadFile(file); string(now) != string(more) {
		t.Fatalf("changed: %s", now)
	}
	r.must(r.call("work", "off", "new", ""))

	// A folder that is the person's, before or while they look at the approval.
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	r.late = func() { _ = hookupWrite(file, []byte("mine")) }
	r.refused(r.call("work", "on", "new", "~/.kevaso/clusters/new"), "made meanwhile")
	r.late = nil
	_ = os.Remove(file)
	if err := hookupWrite(filepath.Join(r.dir("new"), "local.yaml"), []byte("key: admin.key\n")); err != nil {
		t.Fatal(err)
	}
	r.refused(r.call("work", "on", "new", "~/.kevaso/clusters/new"), "no cluster.yaml")
}

// A sign-out ends it, and so does a sign-in to another cluster by that name.
func TestKevasoAdminFollowsTheSignIn(t *testing.T) {
	r := newKevasoAdminRig(t)
	home := r.cas["home"]
	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	delete(r.cas, "home")
	r.must(r.call("work", "get", "", ""))
	r.gone("work")
	r.cas["home"] = home
	r.must(r.call("work", "get", "", ""))

	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	r.cas["home"] = r.cas["lab"]
	r.must(r.call("work", "get", "", ""))
	r.gone("work")

	r.cas["home"] = home
	r.late = func() { r.cas["home"] = r.cas["lab"] }
	r.refused(r.call("work", "on", "home", r.dir("home")), "sign in to the cluster first")
	r.gone("work")
}

// The engine sees a sign-out itself: that the tab looks again in between is not
// needed. And a daemon that starts is told what is on, never more.
func TestKevasoAdminSignOutIsSeen(t *testing.T) {
	r := newKevasoAdminRig(t)
	tell := func(w switchWord) (bool, error) {
		if r.deaf {
			return false, errors.New("no answer")
		}
		r.told = w
		return w.On, nil
	}
	both := func() {
		t.Helper()
		r.must(r.call("work", "on", "home", r.dir("home")), "home")
		r.must(r.call("work", "on", "lab", r.dir("lab")), "home", "lab")
	}
	both()
	r.told = switchWord{}
	if r.e.kevasoAdminRetell("work", tell); !r.told.On || !maps.Equal(r.told.Clusters, r.cas) {
		t.Fatalf("%+v", r.told)
	}
	r.e.kevasoAdminSignedOut("work", "eu", tell)
	r.must(r.call("work", "get", "", ""), "home", "lab")
	r.e.kevasoAdminSignedOut("work", "home", tell)
	if f := r.file("work"); len(f) != 1 || f["lab"].Dir != r.dir("lab") || len(r.told.Clusters) != 1 {
		t.Fatalf("%+v %+v", f, r.told)
	}
	// Signed in again by now.
	r.must(r.call("work", "get", "", ""), "lab")
	r.e.kevasoAdminSignedOut("work", "", tell)
	r.gone("work")
	r.must(r.call("work", "get", "", ""))
	if r.e.kevasoAdminRetell("work", tell); r.told.On {
		t.Fatalf("%+v", r.told)
	}
	// The daemon does not answer: all of it is off, and it is told so until it
	// has taken it, then no more.
	both()
	r.e.clock = vaults.WallClock
	r.deaf = true
	r.e.kevasoAdminSignedOut("work", "home", tell)
	r.gone("work")
	r.e.kevasoAdminRetell("work", tell)
	r.deaf = false
	if !r.told.On {
		t.Fatalf("nothing failed: %+v", r.told)
	}
	if r.e.kevasoAdminRetell("work", tell); r.told.On {
		t.Fatalf("%+v", r.told)
	}
	r.told = switchWord{On: true}
	if r.e.kevasoAdminRetell("work", tell); !r.told.On {
		t.Fatal("told again after it was taken")
	}
}

// Only what was approved since the vault opened is on.
func TestKevasoAdminEndsWithTheLock(t *testing.T) {
	r := newKevasoAdminRig(t)
	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	record, _ := os.ReadFile(r.e.kevasoAdminRecordPath("work"))
	file, _ := os.ReadFile(kevasoAdminFile(r.home, "work"))
	r.e.kevasoAdminLocked("work")
	r.gone("work")
	r.must(r.call("work", "get", "", ""))
	// Neither does putting the files back.
	put := func(rec []byte) {
		t.Helper()
		if err := errors.Join(hookupWrite(r.e.kevasoAdminRecordPath("work"), rec), hookupWrite(kevasoAdminFile(r.home, "work"), file)); err != nil {
			t.Fatal(err)
		}
	}
	put(record)
	r.must(r.call("work", "get", "", ""))
	r.gone("work")

	// Nor while the switch is on for another cluster.
	r.must(r.call("work", "on", "lab", r.dir("lab")), "lab")
	put(record)
	r.must(r.call("work", "get", "", ""), "lab")
	if f := r.file("work"); len(f) != 1 || f["lab"].Dir != r.dir("lab") {
		t.Fatalf("%+v", f)
	}
	r.must(r.call("work", "off", "lab", ""))

	// It locks while the person is asked.
	r.late = func() { r.shut = true; r.e.kevasoAdminLocked("work") }
	r.refused(r.call("work", "on", "home", r.dir("home")), "locked")
	r.gone("work")
	r.late, r.shut = nil, false

	// What the record says is not read, on or off.
	for _, forged := range []string{`{"uses":[{"cluster":"lab"}]}`, "on"} {
		r.must(r.call("work", "on", "home", r.dir("home")), "home")
		put([]byte(forged))
		r.must(r.call("work", "get", "", ""), "home")
		r.must(r.call("work", "off", "home", ""))
		put([]byte(forged))
		r.must(r.call("work", "get", "", ""))
		r.gone("work")
	}

	// The app starts after a crash: before any unlock, both files are there,
	// or only one.
	for _, only := range []string{"", "record", "file"} {
		put(record)
		switch only {
		case "record":
			_ = os.Remove(kevasoAdminFile(r.home, "work"))
		case "file":
			_ = os.Remove(r.e.kevasoAdminRecordPath("work"))
		}
		if got := r.e.kevasoAdminVaults(); !slices.Equal(got, []string{"work"}) {
			t.Fatalf("%s: %v", only, got)
		}
		r.e.kevasoAdminLocked("work")
		r.gone("work")
	}
}

// Whatever fails, it is off in the app.
func TestKevasoAdminFailuresAreOff(t *testing.T) {
	r := newKevasoAdminRig(t)
	r.deaf = true
	r.refused(r.call("work", "on", "home", r.dir("home")), "no answer")
	r.gone("work")
	r.deaf = false
	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	r.deaf = true
	r.refused(r.call("work", "off", "home", ""), "no answer")
	r.gone("work")
	r.deaf = false

	r.must(r.call("work", "on", "home", r.dir("home")), "home")
	file := kevasoAdminFile(r.home, "work")
	if runtime.GOOS == "windows" {
		return
	}
	if err := os.Chmod(filepath.Dir(file), 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(filepath.Dir(file), 0o700) }()
	r.e.clock = vaults.WallClock
	r.e.kevasoAdminLocked("work")
	if r.e.kevasoAdminOn["work"] != nil || len(r.e.Logs()) != 1 {
		t.Fatalf("on %v, %+v", r.e.kevasoAdminOn, r.e.Logs())
	}
	_ = os.Chmod(filepath.Dir(file), 0o700)
	r.must(r.call("work", "get", "", ""))
	r.gone("work")
}

// The hookup and the switch are for the official plugin's app side only.
func TestKevasoAdminSwitchIsTheApps(t *testing.T) {
	r := newKevasoAdminRig(t)
	req, _ := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]any{"op": "on", "cluster": "home", "dir": r.dir("home")})
	raw, _ := r.e.hostMacHookup(context.Background(), "work", "kevaso-admin", &manifest.Manifest{ID: "kevaso-admin", Repository: "github.com/example/kevaso"}, req)
	r.refused(string(raw), "has no Mac hookup")
	r.e.approver = &stubApprover{result: biometric.Approved}
	raw, _ = r.e.hostMacHookup(context.Background(), "work", "kevaso-admin", &manifest.Manifest{ID: "kevaso-admin", Repository: manifest.OfficialRepository}, req)
	r.refused(string(raw), "vault is locked")
	call, _ := protocol.NewRequest(protocol.NumberID(1), "macSwitch", map[string]any{"on": true, "clusters": map[string]string{"home": r.cas["home"]}})
	req, _ = protocol.NewRequest(protocol.NumberID(1), protocol.MethodDaemon, protocol.DaemonParams{Daemon: "kvod", Call: call})
	raw, _ = r.e.hostDaemon(context.Background(), "work", "kevaso-admin", req)
	r.refused(string(raw), "this call is the app's")
}
