//go:build fakes

package kevasoadmin_test

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

var signUserRE = regexp.MustCompile(`^root: /usr/local/bin/kevasod admin sign-user --wait 20s --name credential-vault-[a-z0-9]{10}( --replace)?$`)

// Kevaso Admin signs in with a control plane's SSH address and a key that the
// SSH plugin of the same vault has, after one approval.
func TestSignInOverSSH(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	h := newEngineHarness(t)
	ctx := context.Background()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	h.approve(1)
	must(h.eng.Setup(ctx))
	h.approve(1)
	_, err := h.eng.CreateVault(ctx, "prod", vaults.Options{UnlockFor: 15 * time.Minute})
	must(err)
	unlock := func() {
		t.Helper()
		h.approve(1)
		must(h.eng.Unlock(ctx, "prod", "unlock prod", 0))
	}
	view := func() string { t.Helper(); return h.view("prod", id) }
	try := func() string { t.Helper(); return h.over("prod", clusterHost, "work", "home") }
	asked := func() int { return len(h.bio.Requests()) }
	reason := func() string { r := h.bio.Requests(); return r[len(r)-1].Reason }
	rules := func() string {
		t.Helper()
		list, err := h.eng.Rules("prod")
		must(err)
		raw, _ := json.Marshal(list)
		return string(raw)
	}
	idle := func() {
		t.Helper()
		waitUntil(t, func() bool {
			v := view()
			return !strings.Contains(v, "Signing in…") && !strings.Contains(v, "Asking the clusters…")
		})
	}
	// nothing is what a sign-in that did not go through leaves.
	nothing := func(after string) {
		t.Helper()
		waitUntil(t, func() bool { return h.box.Open() == 0 })
		people := 0
		for _, p := range h.kev.People() {
			if !p.Disabled {
				people++
			}
		}
		if people != 1 || h.kev.Sessions() != 0 || strings.Contains(rules(), clusterHost) || strings.Contains(rules(), "10.0.0.5") {
			t.Fatalf("after %s: %+v, %d sessions, rules %s", after, h.kev.People(), h.kev.Sessions(), rules())
		}
	}
	events := func(kind string) (n int) {
		t.Helper()
		entries, err := h.eng.Audit("prod", audit.Filter{})
		must(err)
		for _, e := range entries {
			if e.Kind == kind {
				n++
			}
		}
		return
	}

	unlock()
	h.install("prod", id)
	const missing = "Add the SSH plugin and your key to this vault first"
	if v := view(); !strings.Contains(v, missing) || strings.Contains(v, `"form"`) {
		t.Fatalf("without the SSH plugin: %s", v)
	}
	h.install("prod", "ssh")
	if v := view(); !strings.Contains(v, missing) {
		t.Fatalf("without a key: %s", v)
	}
	h.submit("prod", "ssh", "ssh-make", map[string]string{"ssh-make-name": "work"})
	v := view()
	if strings.Contains(v, missing) || !strings.Contains(v, "work (SHA256:") || strings.Contains(v, "kvo login") || strings.Contains(v, "invite") {
		t.Fatalf("the form: %s", v)
	}
	key := v[strings.Index(v, "work (SHA256:")+6:][:50]

	// Nothing is asked, and nothing dialled, for what cannot be.
	before, dials := asked(), len(h.dials)
	for _, bad := range [][3]string{{"", "work", ""}, {"127.0.0.1", "work", ""}, {"[::1]:22", "work", ""}, {"192.168.7.20:0", "work", ""}, {"a b", "work", ""}, {"Root@192.168.7.20", "work", ""}, {"-oProxyCommand=x@192.168.7.20", "work", ""},
		{"192.168.7.20/x", "work", ""}, {clusterHost, "other", ""}, {clusterHost, "", ""}, {clusterHost, "work", "Bad Name"}} {
		if v := h.over("prod", bad[0], bad[1], bad[2]); !strings.Contains(v, `"level":"error"`) {
			t.Errorf("%q: %s", bad, v)
		}
	}
	if asked() != before || len(h.dials) != dials {
		t.Fatalf("%d prompts, %v", asked()-before, h.dials[dials:])
	}

	// kvoadm knows another server key for that address.
	folder := filepath.Join(home, ".kevaso", "clusters", "home")
	must(os.MkdirAll(folder, 0o700))
	known := func(key string) {
		must(os.WriteFile(filepath.Join(folder, "cluster.yaml"), []byte("cluster: home\nhosts:\n  home1:\n    addresses: [\"root@"+clusterHost+"\"]\n    hostKey: "+key+"\n"), 0o600))
	}
	known("SHA256:something-else")
	if v := try(); !strings.Contains(v, "than kvoadm has for it in ~/.kevaso/clusters/home") || asked() != before {
		t.Fatalf("another key in kvoadm's folder: %s", v)
	}
	known(ssh.FingerprintSHA256(h.box.HostKey()))

	// Turned down.
	must(h.bio.Script(biometric.Cancelled))
	if v := try(); !strings.Contains(v, "the login was not approved") || len(h.box.Logins()) != 0 {
		t.Fatalf("turned down: %s", v)
	}
	want := "Kevaso Admin logs in once as root@" + sshAddr + " (server " + ssh.FingerprintSHA256(h.box.HostKey()) + ") with the SSH plugin's key work (" + key + "), and keeps an administrator's sign-in to the cluster there (port 6443) in vault prod."
	if reason() != want {
		t.Fatalf("the approval:\n%s\n%s", reason(), want)
	}
	nothing("turning it down")

	// The key goes while the person looks at the approval, and the vault locks
	// while they do.
	prompted := func(f func()) {
		must(h.bio.SetOnPrompt(func(r biometric.Request) {
			if strings.Contains(r.Reason, "logs in once") {
				f()
			}
		}))
	}
	prompted(func() {
		for _, ev := range []protocol.UIParams{{Kind: protocol.UISelect, ID: "ssh-keys", Rows: []string{"k-work"}}, {Kind: protocol.UIClick, ID: "ssh-remove-open"}, {Kind: protocol.UIClick, ID: "ssh-remove-now"}} {
			if _, err := h.eng.PluginEvent(ctx, "prod", "ssh", ev); err != nil {
				t.Error(err)
			}
		}
		h.submit("prod", "ssh", "ssh-make", map[string]string{"ssh-make-name": "work"})
	})
	h.approve(1)
	if v := try(); !strings.Contains(v, "changed meanwhile") || len(h.box.Logins()) != 0 {
		t.Fatalf("another key of that name: %s", v)
	}
	locked := make(chan error, 1)
	prompted(func() { locked <- h.eng.Lock("prod") })
	h.approve(1)
	_, _ = h.eng.PluginEvent(ctx, "prod", id, sshEvent(t, clusterHost, "work", "home"))
	must(<-locked)
	must(h.bio.SetOnPrompt(nil))
	if h.bio.Queued() == 0 {
		h.approve(1)
	}
	must(h.eng.Unlock(ctx, "prod", "unlock prod", 0))
	if len(h.box.Logins()) != 0 {
		t.Fatalf("a login after the lock: %v", h.box.Logins())
	}
	nothing("a lock at the approval")

	// The server's key changes after the approval.
	prompted(h.box.NewHostKey)
	h.approve(1)
	try()
	waitUntil(t, func() bool { return strings.Contains(view(), "now has another server key") })
	must(h.bio.SetOnPrompt(nil))
	nothing("another server key")
	known(ssh.FingerprintSHA256(h.box.HostKey()))

	// The machine says that its cluster is somewhere else: a second approval.
	h.box.Set(func(m *kevaso.MachineState) {
		m.Unit = kevaso.Unit("control-plane --name home1 --internal-ip 10.0.0.5 --cluster home")
	})
	before = asked()
	must(h.bio.Script(biometric.Approved, biometric.Cancelled))
	try()
	waitUntil(t, func() bool { return strings.Contains(view(), "the cluster's address was not approved") })
	if want := "The control plane at 192.168.7.20 says that cluster home is at 10.0.0.5:6443. Let Kevaso Admin go there and sign in as an administrator, in vault prod."; reason() != want || asked() != before+2 {
		t.Fatalf("%d prompts, %s", asked()-before, reason())
	}
	if slices.Contains(h.dials, "10.0.0.5:6443") {
		t.Fatal("the vault went to an address nobody approved")
	}
	nothing("turning down the address")
	// Odd ones are not even asked about.
	for _, odd := range []string{"https://127.0.0.1:6443", "https://169.254.169.254:80", "https://224.0.0.1:6443", "https://a\u202e.example.com"} {
		h.box.Set(func(m *kevaso.MachineState) { m.API = odd })
		before = asked()
		h.approve(1)
		try()
		waitUntil(t, func() bool { return strings.Contains(view(), "that cannot be used") })
		if asked() != before+1 {
			t.Fatalf("%s: %s", odd, reason())
		}
	}
	h.box.Set(func(m *kevaso.MachineState) {
		m.API = ""
		m.Unit = kevaso.Unit("control-plane --name home1 --internal-ip " + clusterHost + " --cluster home")
	})
	nothing("odd addresses")

	// The vault locks while the daemon is on the machine.
	h.box.Set(func(m *kevaso.MachineState) {
		m.OnScript = sync.OnceFunc(func() { locked <- h.eng.Lock("prod") })
	})
	h.approve(1)
	_, _ = h.eng.PluginEvent(ctx, "prod", id, sshEvent(t, clusterHost, "work", "home"))
	must(<-locked)
	h.box.Set(func(m *kevaso.MachineState) { m.OnScript = nil })
	unlock()
	nothing("a lock on the machine")
	idle()

	// Logins that fail before they are signed leave no grant behind: the SSH
	// plugin keeps only 4.
	must(os.RemoveAll(folder))
	prompted(h.box.NewHostKey)
	for range 5 {
		h.approve(1)
		try()
		waitUntil(t, func() bool { return strings.Contains(view(), "another server key than the one you approved") })
		idle()
	}
	must(h.bio.SetOnPrompt(nil))
	must(os.MkdirAll(folder, 0o700))
	known(ssh.FingerprintSHA256(h.box.HostKey()))
	nothing("other server keys")

	// It fails after the user was made.
	h.kev.BreakLogins(true)
	h.approve(1)
	try()
	waitUntil(t, func() bool { return strings.Contains(view(), "made for this and switched off again") })
	h.kev.BreakLogins(false)
	h.invites = append(h.invites, h.kev.Invites()...)
	nothing("a failed sign-in")

	// And it goes well: one approval, with both switches off. The way to the
	// machine is closed again, and the one to the API stays.
	before = asked()
	started, done, failed := events("kevaso.ssh.started"), events("kevaso.ssh.done"), events("kevaso.ssh.failed")
	h.signIn("prod", "")
	if v := view(); asked() != before+1 || strings.Contains(v, `"level":"error"`) || !strings.Contains(v, "kevaso-admin-out:home") {
		t.Fatalf("%d approvals: %s", asked()-before, v)
	}
	waitUntil(t, func() bool { return events("kevaso.ssh.done") == done+1 })
	if events("kevaso.ssh.started") != started+1 || events("kevaso.ssh.failed") != failed || started != failed {
		t.Fatalf("the activity: %d started, %d failed before", started, failed)
	}
	if r := rules(); !strings.Contains(r, clusterAddr) || strings.Contains(r, sshAddr) {
		t.Fatalf("rules %s", r)
	}
	waitUntil(t, func() bool { return h.box.Open() == 0 })
	logins := h.box.Logins()
	if ran := h.box.Ran(); slices.ContainsFunc(ran, func(c string) bool { return c != "root: sh" && !signUserRE.MatchString(c) }) || !strings.HasPrefix(logins[len(logins)-1], "root SHA256:") {
		t.Fatalf("%v %v", ran, logins)
	}
	// The table says which login it was. A record of an earlier version has
	// no user and no key, and works all the same.
	if v := view(); !strings.Contains(v, `"key":"work","kvoadm":"Off","machine":"root@192.168.7.20","state":"Signed in"`) {
		t.Fatalf("the table: %s", v)
	}
	must(h.eng.Lock("prod"))
	files, _ := filepath.Glob(filepath.Join(h.disks, "prod", "data", "*", "*", "clusters", "home*"))
	if len(files) != 1 {
		t.Fatalf("the record: %v", files)
	}
	var record map[string]any
	raw, err := os.ReadFile(files[0])
	must(err)
	must(json.Unmarshal(raw, &record))
	machine, _ := record["machine"].(map[string]any)
	if machine["user"] != "root" || !strings.HasPrefix(fmt.Sprint(machine["key"]), "SHA256:") {
		t.Fatalf("the record's machine: %v", machine)
	}
	delete(machine, "user")
	delete(machine, "key")
	raw, err = json.Marshal(record)
	must(err)
	must(os.WriteFile(files[0], raw, 0o600))
	unlock()
	idle()
	if v := view(); !strings.Contains(v, `"key":"–","kvoadm":"Off","machine":"192.168.7.20","state":"Signed in"`) {
		t.Fatalf("a record of an earlier version: %s", v)
	}

	// Again, the same user in the cluster. kvoadm logs in as ubuntu there, so
	// that is who an address alone means. The approval says what they become.
	must(os.WriteFile(filepath.Join(folder, "cluster.yaml"), []byte("hosts:\n  home1:\n    addresses: [\"ubuntu@"+clusterHost+":22\"]\n    hostKey: "+ssh.FingerprintSHA256(h.box.HostKey())+"\n"), 0o600))
	people := len(h.kev.People())
	h.approve(1)
	try()
	idle()
	if v := view(); len(h.kev.People()) != people || h.kev.Sessions() != 1 || strings.Contains(v, `"level":"error"`) {
		t.Fatalf("%+v, %d sessions, %s", h.kev.People(), h.kev.Sessions(), v)
	}
	want = "Kevaso Admin logs in once as ubuntu@" + sshAddr + " (server " + ssh.FingerprintSHA256(h.box.HostKey()) + ") with the SSH plugin's key work (" + key + "), works there as root with sudo, and keeps an administrator's sign-in to the cluster there (port 6443) in vault prod."
	if long := strings.Replace(want, " ("+key+")", "", 1); reason() != want && reason() != long {
		t.Fatalf("the approval:\n%s\n%s", reason(), want)
	}
	if logins := h.box.Logins(); !strings.HasPrefix(logins[len(logins)-1], "ubuntu SHA256:") {
		t.Fatal(logins)
	}
	for _, c := range h.kev.Certificates() {
		if c.Used && !c.Ended {
			t.Fatalf("a certificate of %s is still good", c.Name)
		}
	}
	// Whom the person names is who it is, and the tab says what a sign-in left.
	h.box.Set(func(m *kevaso.MachineState) { m.NoReplace = true })
	h.approve(1)
	h.over("prod", "root@"+clusterHost, "work", "home")
	idle()
	if v := view(); !strings.Contains(reason(), " as root@") || !strings.Contains(v, "could not be ended. It is good until") {
		t.Fatalf("%s: %s", reason(), v)
	}
	h.box.Set(func(m *kevaso.MachineState) { m.NoReplace = false })

	// The app may not keep the address: the sign-in ends again, and the tab
	// says so. The block is there when the daemon is done.
	h.box.Set(func(m *kevaso.MachineState) {
		m.OnReplace = func() {
			if err := h.eng.Block("prod", clusterAddr); err != nil {
				t.Error(err)
			}
		}
	})
	h.approve(1)
	try()
	idle()
	h.box.Set(func(m *kevaso.MachineState) { m.OnReplace = nil })
	if v := view(); !strings.Contains(v, "so this vault signed out of it again") || !strings.Contains(v, "which could not be told") || strings.Contains(v, "kevaso-admin-out:home") {
		t.Fatalf("a blocked address: %s", v)
	}
	h.approve(1)
	must(h.eng.Unblock(ctx, "prod", clusterAddr))
	h.kev.EndSessions()

	// Signing in again keeps the cluster's name: the field for a new one takes no
	// dots, and what the form did not offer is refused.
	h.signIn("prod", "home.lab")
	idle()
	h.kev.EndSessions()
	form, err := h.eng.PluginEvent(ctx, "prod", id, protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-again:home.lab"})
	must(err)
	if v := string(form); strings.Contains(v, `"kind":"name"`) || !strings.Contains(v, `"options":[{"label":"home.lab","value":"home.lab"}]`) {
		t.Fatalf("signing in again: %s", form)
	}
	before = asked()
	if v := h.over("prod", clusterHost, "work", "homelab"); !strings.Contains(v, "not what was typed") || asked() != before {
		t.Fatalf("another name: %s", v)
	}
	h.signIn("prod", "home.lab")
	idle()
	if v := h.submitOut("prod", "home.lab"); strings.Contains(v, `"level":"error"`) || strings.Contains(v, "home.lab") {
		t.Fatalf("signed out: %s", v)
	}

	// kvoadm knows the machine by another of its keys, which is then the one to
	// approve, now and without kvoadm's folder.
	private, err := rsa.GenerateKey(rand.Reader, 2048)
	must(err)
	older, err := ssh.NewSignerFromKey(private)
	must(err)
	h.box.Set(func(m *kevaso.MachineState) { m.More = []ssh.Signer{older} })
	known(ssh.FingerprintSHA256(older.PublicKey()))
	for range 2 {
		h.signIn("prod", "home")
		idle()
		if r := reason(); !strings.Contains(r, "(server "+ssh.FingerprintSHA256(older.PublicKey())+")") {
			t.Fatal(r)
		}
		must(os.RemoveAll(folder))
	}
	must(os.MkdirAll(folder, 0o700))
	known("SHA256:something-else")
	before = asked()
	if v := try(); !strings.Contains(v, "than kvoadm has for it") || asked() != before {
		t.Fatalf("none of its keys: %s", v)
	}
	// Without a common key exchange nothing is asked.
	h.box.Set(func(m *kevaso.MachineState) { m.Kex = []string{ssh.InsecureKeyExchangeDH14SHA1} })
	if v := try(); !strings.Contains(v, "did not answer as an SSH server that this app can use") || asked() != before {
		t.Fatalf("an old key exchange: %s", v)
	}
	h.box.Set(func(m *kevaso.MachineState) { m.More, m.Kex = nil, nil })

	// The machine changes its key later: refused before anything is asked.
	must(os.RemoveAll(folder))
	h.box.NewHostKey()
	before = asked()
	if v := try(); !strings.Contains(v, "has another server key") || !strings.Contains(v, "sign out of home first") || asked() != before {
		t.Fatalf("a new server key: %s", v)
	}
	if v := h.submitOut("prod", "home"); strings.Contains(v, `"level":"error"`) || strings.Contains(rules(), clusterHost) || h.kev.Sessions() != 0 {
		t.Fatalf("signed out: %s", v)
	}
}

func sshEvent(t *testing.T, address, key, name string) protocol.UIParams {
	t.Helper()
	in := map[string]protocol.UIValue{}
	for k, s := range map[string]string{"address": address, "key": key, "name": name} {
		v, err := protocol.NewStringValue(s)
		if err != nil {
			t.Fatal(err)
		}
		in["kevaso-admin-ssh-"+k] = v
	}
	return protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-admin-ssh", Values: in}
}
