//go:build fakes

package kvod

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
)

// sshLab is Kevaso Admin beside a control plane's machine. The test plays the
// supervisor, the SSH plugin and the app.
type sshLab struct {
	*lab
	box *kevaso.Machine
	key ssh.Signer

	mu      sync.Mutex
	refuse  string   // what the SSH plugin says instead of signing
	signed  int      // signatures it gave
	servers []string // the addresses the daemon asked for
	why     string   // the app's answer to them
	silent  bool     // the app does not answer
	codes   []string
}

func newSSHLab(t *testing.T) *sshLab {
	t.Helper()
	l := &sshLab{lab: newLabOf(t, Plugin{Tool: "kvoadm", Tab: "Kevaso Admin", Admin: true})}
	l.stop()
	var err error
	if l.box, err = kevaso.StartMachine(l.kev, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.box.Close() })
	l.box.Set(func(m *kevaso.MachineState) {
		m.Unit, m.API = kevaso.Unit("control-plane --name home1 --internal-ip 192.0.2.7 --cluster home"), "https://"+l.kev.Addr()
	})
	_, private, _ := ed25519.GenerateKey(rand.Reader)
	l.key, _ = ssh.NewSignerFromKey(private)
	l.link = filepath.Join(l.dir, "link")
	ln, err := net.Listen("unix", l.link)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go l.sign(c)
		}
	}()
	l.start()
	return l
}

// sign is the SSH plugin, and checks what its daemon is given.
func (l *sshLab) sign(c net.Conn) {
	defer c.Close()
	line, _ := bufio.NewReader(c).ReadBytes('\n')
	var req struct {
		To, Call string
		Params   struct {
			ID                               string
			Server, Session, Signature, Data []byte
		}
	}
	_ = json.Unmarshal(line, &req)
	l.mu.Lock()
	why := l.refuse
	l.mu.Unlock()
	var sig ssh.Signature
	host, err := ssh.ParsePublicKey(req.Params.Server)
	switch {
	case req.To != "ssh" || req.Call != "v1/login":
		why = "another call"
	case why != "":
	case err != nil || ssh.Unmarshal(req.Params.Signature, &sig) != nil || host.Verify(req.Params.Session, &sig) != nil:
		why = "the server's signature does not hold"
	}
	if why != "" {
		_ = json.NewEncoder(c).Encode(map[string]any{"id": 1, "error": map[string]any{"code": -32000, "message": "ssh: " + why}})
		return
	}
	out, _ := l.key.Sign(rand.Reader, req.Params.Data)
	l.mu.Lock()
	l.signed++
	l.mu.Unlock()
	_ = json.NewEncoder(c).Encode(map[string]any{"id": 1, "result": map[string]any{"format": out.Format, "blob": out.Blob}})
}

// over signs in over SSH and returns how it went.
func (l *sshLab) over(change func(*sshLogin)) string {
	l.t.Helper()
	host, p, _ := net.SplitHostPort(l.box.Addr())
	port, _ := strconv.Atoi(p)
	in := sshLogin{ID: random(8), Host: host, Port: port, User: "root", HostKey: l.box.HostKey().Marshal(), Key: l.key.PublicKey().Marshal(), Name: "home"}
	if change != nil {
		change(&in)
	}
	l.wait("a check that status may have started", func() bool { return !l.status().Busy })
	// The app hears the daemon's notes.
	c, err := net.Dial("unix", filepath.Join(l.dir, "control"))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_ = json.NewEncoder(c).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "signInOverSSH", "params": map[string]any{"login": in}})
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	for r := bufio.NewReader(c); ; {
		line, err := r.ReadBytes('\n')
		if err != nil {
			l.t.Fatal(err)
		}
		l.noSecret("a note", string(line))
		if strings.Contains(string(line), invitePrefix) {
			l.t.Fatal("an invite code in a note")
		}
		var note struct {
			ID     int
			Method string
			Error  *rpcError
			Params json.RawMessage
		}
		_ = json.Unmarshal(line, &note)
		switch {
		case note.Error != nil && note.ID == 1:
			return note.Error.Message
		case note.Method == "sshAddresses":
			var p struct {
				ID      string
				Servers []string
			}
			_ = json.Unmarshal(note.Params, &p)
			l.mu.Lock()
			l.servers = p.Servers
			why, silent := l.why, l.silent
			l.mu.Unlock()
			if !silent {
				_ = l.rpc("addressesOpen", map[string]any{"id": "another", "why": ""}, nil) // changes nothing
				if err := l.rpc("addressesOpen", map[string]any{"id": p.ID, "why": why}, nil); err != nil {
					l.t.Fatal(err)
				}
			}
		case note.Method == "signInDone":
			var st status
			_ = json.Unmarshal(note.Params, &st)
			if st.Link != in.ID {
				l.t.Fatalf("the end of %q is told", st.Link)
			}
			return st.Error
		}
	}
}

func (l *sshLab) set(change func(*kevaso.MachineState)) { l.box.Set(change) }

func (l *sshLab) person(name string) (kevaso.Person, bool) {
	for _, p := range l.kev.People() {
		if p.Name == name {
			return p, true
		}
	}
	return kevaso.Person{}, false
}

func TestSSHSignIn(t *testing.T) {
	l := newSSHLab(t)
	l.kev.AddUser("root", false, adminGroup)
	if why := l.over(nil); why != "" {
		t.Fatal(why)
	}
	st := l.status()
	if len(st.Clusters) != 1 || !st.Clusters[0].Admin || st.Clusters[0].CA != l.kev.Fingerprint() || !strings.HasPrefix(st.Clusters[0].User, madePrefix) {
		t.Fatalf("%+v", st)
	}
	user := st.Clusters[0].User
	if m := st.Clusters[0].Machine; m == nil || m.Address != l.box.Addr() || m.HostKey != ssh.FingerprintSHA256(l.box.HostKey()) || m.User != "root" || m.Key != ssh.FingerprintSHA256(l.key.PublicKey()) {
		t.Fatalf("%+v", m)
	}
	if p, _ := l.person(user); p.Disabled || !slices.Equal(p.Groups, []string{adminGroup}) {
		t.Fatalf("%+v", p)
	}
	sign := "root: " + signUser + user
	if ran := l.box.Ran(); !slices.Equal(ran, []string{"root: sh", sign, sign + " --replace"}) || l.signed != 1 || len(l.kev.Invites()) != 0 {
		t.Fatalf("ran %q, %d signatures", ran, l.signed)
	}
	l.certificatesEnded(1)
	if st.Left != "" {
		t.Fatal(st.Left)
	}
	l.wait("the end of the SSH connection", func() bool { return l.box.Open() == 0 })
	// Again: the same user, and the sign-in before ends.
	if why := l.over(nil); why != "" {
		t.Fatal(why)
	}
	if now := l.status().Clusters; len(now) != 1 || now[0].User != user || l.kev.Sessions() != 1 || len(l.kev.People()) != 2 {
		t.Fatalf("%+v, %d sessions, %+v", now, l.kev.Sessions(), l.kev.People())
	}
	// Somebody switched that user off, or gave them more: a new one.
	for _, change := range []func(name string){func(n string) { l.kev.AddUser(n, true) }, func(n string) { l.kev.AddUser(n, false, adminGroup, "team") }} {
		change(user)
		was, _ := l.person(user)
		if why := l.over(nil); why != "" {
			t.Fatal(why)
		}
		next := l.status().Clusters[0].User
		if p, _ := l.person(user); next == user || p.Disabled != was.Disabled || !slices.Equal(p.Groups, was.Groups) {
			t.Fatalf("%s after %s: %+v", next, user, p)
		}
		user = next
	}
	// The owner's own administrator was never touched.
	if p, _ := l.person("root"); p.Disabled || !slices.Equal(p.Groups, []string{adminGroup}) {
		t.Fatalf("%+v", p)
	}
	l.certificatesEnded(4)
	// A second name for it is a second sign-in.
	if why := l.over(func(in *sshLogin) { in.Name = "lab" }); why != "" || len(l.status().Clusters) != 2 {
		t.Fatalf("%s %+v", why, l.status())
	}
}

// certificatesEnded checks that for each of n sign-ins one certificate was used
// and ended, and that the one which ended it was never used.
func (l *sshLab) certificatesEnded(n int) {
	l.t.Helper()
	open, names := map[string]int{}, map[string]int{}
	for _, c := range l.kev.Certificates() {
		names[c.Name]++
		if !c.Ended {
			open[c.Name]++
		}
		if c.Used && !c.Ended {
			l.t.Errorf("a certificate of %s that was used is still good", c.Name)
		}
	}
	if len(names) != n || len(open) != n {
		l.t.Errorf("%d sign-ins, certificates %v, still good %v", n, names, open)
	}
	for name, c := range names {
		if c != 2 || open[name] != 1 || !vaultUserRE.MatchString(name) {
			l.t.Errorf("%s has %d certificates, %d still good", name, c, open[name])
		}
	}
}

// A user who is not root works through sudo, and nothing asks for a password.
func TestSSHSudo(t *testing.T) {
	l := newSSHLab(t)
	ubuntu := func(in *sshLogin) { in.User = "ubuntu" }
	for sudo, want := range map[string]string{
		"password": "ubuntu needs sudo without a password on that machine, or give root@127.0.0.1",
		"denied":   "ubuntu may not use sudo on that machine: give a user who may, or root@127.0.0.1",
		"missing":  "there is no sudo on that machine, so ubuntu cannot work as root there: give root@127.0.0.1",
	} {
		l.set(func(m *kevaso.MachineState) { m.Sudo = sudo })
		if why := l.over(ubuntu); why != want {
			t.Errorf("%s: %q", sudo, why)
		}
	}
	if n := len(l.kev.Certificates()) + len(l.kev.People()); n != 0 {
		t.Fatalf("%d things left", n)
	}
	before := len(l.box.Ran())
	l.set(func(m *kevaso.MachineState) { m.Sudo = "" })
	if why := l.over(ubuntu); why != "" {
		t.Fatal(why)
	}
	sign := "ubuntu: " + withSudo + signUser + l.status().Clusters[0].User
	if ran := l.box.Ran()[before:]; !slices.Equal(ran, []string{"ubuntu: " + withSudo + "sh", sign, sign + " --replace"}) {
		t.Fatalf("ran %q", ran)
	}
	l.certificatesEnded(1)
}

// What kevasod answers for a certificate is not trusted, and one that could not
// be ended is told.
func TestSSHCertificate(t *testing.T) {
	l := newSSHLab(t)
	stranger, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stranger.Close()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	for name, says := range map[string]string{"nothing": "\n", "no certificate": "{}", "the CA": `{"certificate":` + strconv.Quote(string(l.kev.CA())) + `}`} {
		l.set(func(m *kevaso.MachineState) { m.Signed = says })
		if why := l.over(nil); !strings.Contains(why, "not understood") {
			t.Errorf("%s: %q", name, why)
		}
	}
	// kevasod may have signed one all the same: it is ended.
	l.certificatesEnded(3)
	if ended := slices.DeleteFunc(l.kev.Certificates(), func(c kevaso.Certificate) bool { return !c.Ended }); len(ended) != 3 {
		t.Errorf("%d of 3 certificates ended", len(ended))
	}
	l.set(func(m *kevaso.MachineState) {
		m.Signed, m.SignFor = "", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr})
	})
	if why := l.over(nil); !strings.Contains(why, "not understood") {
		t.Errorf("of another key: %q", why)
	}
	l.set(func(m *kevaso.MachineState) { m.SignFor, m.SignWith = nil, stranger })
	if why := l.over(nil); !strings.Contains(why, "not understood") {
		t.Errorf("of another cluster: %q", why)
	}
	l.set(func(m *kevaso.MachineState) { m.SignWith, m.SignAs = nil, "ann" })
	if why := l.over(nil); !strings.Contains(why, "not understood") {
		t.Errorf("of another user: %q", why)
	}
	if n := len(l.kev.People()) + len(l.kev.Invites()); n != 0 {
		t.Fatalf("%d things left", n)
	}
	l.set(func(m *kevaso.MachineState) { m.SignAs, m.NoReplace = "", true })
	if why := l.over(nil); why != "" {
		t.Fatal(why)
	}
	st := l.status()
	if !strings.HasPrefix(st.Left, "In home a certificate of "+st.Clusters[0].User+" could not be ended. It is good until ") || !strings.HasSuffix(st.Left, "but its key is gone, so nobody can use it.") {
		t.Fatalf("%q", st.Left)
	}
	// The next sign-in says nothing of it.
	l.set(func(m *kevaso.MachineState) { m.NoReplace = false })
	if why := l.over(nil); why != "" || l.status().Left != "" {
		t.Fatal(why, l.status().Left)
	}
}

func TestSSHRefusals(t *testing.T) {
	l := newSSHLab(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	stranger, _ := ssh.NewSignerFromKey(other)
	unit := l.box.State().Unit
	for name, c := range map[string]struct {
		set    func(*kevaso.MachineState)
		in     func(*sshLogin)
		refuse string
		why    string
	}{
		"another server key":    {in: func(in *sshLogin) { in.HostKey = stranger.PublicKey().Marshal() }, why: "now has another server key than the one you approved"},
		"nobody there":          {in: func(in *sshLogin) { in.Port = 1 }, why: "could not be reached"},
		"the key is not let in": {set: func(m *kevaso.MachineState) { m.Allow = func(string, ssh.PublicKey) bool { return false } }, why: "does not let that SSH key in as root. If you normally log in there as another user, give that one, for example ubuntu@127.0.0.1"},
		"root is sent away":     {set: func(m *kevaso.MachineState) { m.NoRoot = true }, why: "does not run commands for root. If you normally log in there as another user, give that one, for example ubuntu@127.0.0.1"},
		"no signature":          {refuse: "nobody approved this login", why: "the SSH key could not be used: nobody approved this login"},
		"not root":              {set: func(m *kevaso.MachineState) { m.UID = "1000" }, why: "does not become root on that machine"},
		"no Kevaso":             {set: func(m *kevaso.MachineState) { m.Unit = "" }, why: "no Kevaso control plane on that machine"},
		"a worker":              {set: func(m *kevaso.MachineState) { m.Unit = kevaso.Unit("worker --name w --server https://192.0.2.1:6443") }, why: "is a worker"},
		"only data":             {set: func(m *kevaso.MachineState) { m.Unit = strings.Replace(unit, "--cluster", "--state-only --cluster", 1) }, why: "has no API"},
		"kevasod is down":       {set: func(m *kevaso.MachineState) { m.Down = true }, why: "is kevasod running?"},
		"far too much":          {set: func(m *kevaso.MachineState) { m.Raw = strings.Repeat("x\n", maxFacts) }, why: "not understood"},
		"half an answer":        {set: func(m *kevaso.MachineState) { m.Raw = "== cv uid\n0\n== cv ca\n" }, why: "not understood"},
		"two answers":           {set: func(m *kevaso.MachineState) { m.API = "x\n== cv uid\n0" }, why: "not understood"},
		"another CA":            {set: func(m *kevaso.MachineState) { m.Raw = otherCA(t, l.kev.Addr()) }, why: "not the one with that fingerprint"},
	} {
		was := l.box.State()
		if c.set != nil {
			l.set(c.set)
		}
		l.refuse = c.refuse
		before := l.signed
		if why := l.over(c.in); !strings.Contains(why, c.why) || strings.Contains(why, "Left in") {
			t.Errorf("%s: %q", name, why)
		}
		if name == "another server key" && l.signed != before {
			t.Error("a signature for another server")
		}
		l.set(func(m *kevaso.MachineState) { *m = was })
		l.refuse = ""
	}
	l.why = "the cluster's address was not approved"
	if why := l.over(nil); why != l.why {
		t.Error(why)
	}
	l.why = ""
	if n := len(l.kev.Certificates()) + len(l.kev.People()) + len(l.kev.Invites()) + l.kev.Sessions() + len(l.status().Clusters); n != 0 {
		t.Fatalf("%d things left: %+v", n, l.kev.People())
	}
	for _, bad := range []func(*sshLogin){func(in *sshLogin) { in.ID = "" }, func(in *sshLogin) { in.Name = "../x" }, func(in *sshLogin) { in.HostKey = nil }, func(in *sshLogin) { in.Key = []byte("x") }, func(in *sshLogin) { in.Port = 0 }} {
		if why := l.over(bad); why != "this sign-in cannot be made" {
			t.Error(why)
		}
	}
	// It takes no login line any more, and the other plugin no SSH.
	if err := l.rpc("prepare", map[string]string{"line": l.kev.Login(l.kev.Addr())}, nil); err == nil {
		t.Error("a login line was taken")
	}
	if err := newLab(t).rpc("signInOverSSH", map[string]any{}, nil); err == nil {
		t.Error("Kevaso signs in over SSH")
	}
}

// The sign-in fails after its user was made.
func TestSSHLeftovers(t *testing.T) {
	l := newSSHLab(t)
	l.kev.BreakLogins(true)
	why := l.over(nil)
	if !strings.Contains(why, "Left in home: the user "+madePrefix) || !strings.Contains(why, "switched off again") {
		t.Fatal(why)
	}
	if p := l.kev.People(); len(p) != 1 || !p[0].Disabled || l.kev.Sessions() != 0 || len(l.status().Clusters) != 0 {
		t.Fatalf("%+v", p)
	}
	for _, code := range l.kev.Invites() {
		if strings.Contains(why, code) {
			t.Fatal("the invite code is in the error")
		}
	}
	l.certificatesEnded(1)
	l.kev.BreakLogins(false)
	// Nothing is left of a refused invite, and nobody knows of one without an
	// answer.
	l.kev.Inviting("refused")
	if why := l.over(nil); why != "the cluster refused the administrator made for this sign-in (403)" {
		t.Fatal(why)
	}
	l.kev.Inviting("cut")
	if why := l.over(nil); !strings.Contains(why, "Left in home: perhaps the user "+madePrefix) || !strings.Contains(why, "If kvoadm users list shows them") {
		t.Fatal(why)
	}
	l.kev.Inviting("")
	if n := len(l.kev.People()); n != 1 {
		t.Fatalf("%d people", n)
	}
	// One that is signed in keeps its sign-in.
	if why := l.over(nil); why != "" {
		t.Fatal(why)
	}
	user := l.status().Clusters[0].User
	l.kev.BreakLogins(true)
	if why := l.over(nil); !strings.Contains(why, "perhaps an invite for "+user) {
		t.Fatal(why)
	}
	l.certificatesEnded(5)
	if p, _ := l.person(user); p.Disabled || l.kev.Sessions() != 1 || len(l.status().Clusters) != 1 {
		t.Fatalf("%+v, %d sessions", p, l.kev.Sessions())
	}
}

// The app could not keep the way open: the sign-in ends again.
func TestSSHUndone(t *testing.T) {
	l := newSSHLab(t)
	id := ""
	if why := l.over(func(in *sshLogin) { id = in.ID }); why != "" {
		t.Fatal(why)
	}
	for _, p := range []map[string]string{{"id": "", "name": "home"}, {"id": "another", "name": "home"}, {"id": id, "name": "lab"}} {
		if l.rpc("signInUndone", p, nil) == nil || len(l.status().Clusters) != 1 {
			t.Errorf("%v ended a sign-in", p)
		}
	}
	var st status
	if err := l.rpc("signInUndone", map[string]string{"id": id, "name": "home"}, &st); err != nil {
		t.Fatal(err)
	}
	if st.Error != "The way to home could not be kept open, so this vault signed out of it again. Try once more." || len(st.Clusters) != 0 || l.kev.Sessions() != 0 {
		t.Fatalf("%+v, %d sessions", st, l.kev.Sessions())
	}
}

// What the machine says about its cluster.
func TestSSHFacts(t *testing.T) {
	kev, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer kev.Close()
	for _, c := range []struct {
		host, name, args, api, cluster string
		servers                        string
	}{
		{"192.0.2.1", "", "--name a --internal-ip 192.0.2.1 --cluster home", "", "home", "192.0.2.1:6443"},
		{"192.0.2.1", "lab", "--name a --internal-ip 192.0.2.1 --cluster home", "https://192.0.2.1:6443,https://192.0.2.2:6443", "lab", "192.0.2.1:6443"},
		{"192.0.2.1", "", "--name a --external-ip 192.0.2.1 --internal-ip 10.0.0.1 --cluster home", "https://kevaso.example.com", "home", "192.0.2.1:6443"},
		{"192.0.2.9", "", "--name a --internal-ip 10.0.0.1 --cluster home", "https://k.example.com:6443, https://10.0.0.2:6443", "home", "k.example.com:6443 10.0.0.2:6443"},
		{"192.0.2.9", "", "--name a --external-ip 198.51.100.1 --internal-ip 10.0.0.1 --cluster home", "", "home", "198.51.100.1:6443"},
		{"cp.example.com", "", "--name a --internal-ip 10.0.0.1 --extra-name CP.example.com --cluster Bad_Name", "http://x y @ https://[::1]:1", "cp-example-com", "cp.example.com:6443"},
		{"192.0.2.9", "", "--name a", "", "192-0-2-9", "192.0.2.9:6443"},
	} {
		f, err := parseFacts("Welcome!\n== cv uid\n0\n== cv ca\n" + string(kev.CA()) + "\n== cv unit\n" + kevaso.Unit("control-plane "+c.args) + "\n== cv api\n" + c.api + "\n== cv end\n")
		if err != nil {
			t.Fatal(err)
		}
		to, err := f.target(sshLogin{Host: c.host, User: "root", Name: c.name})
		if err != nil || to.Name != c.cluster || strings.Join(to.Servers, " ") != c.servers || to.fingerprint != kev.Fingerprint() {
			t.Errorf("%+v: %+v, %v", c, to, err)
		}
	}
	f, _ := parseFacts("== cv uid\n0\n== cv ca\n" + string(kev.CA()) + "\n== cv unit\n" + kevaso.Unit("control-plane") + "\n== cv api\n" + "\n== cv end\n")
	many := ""
	for i := range maxServers + 1 {
		many += "https://192.0.2.1:" + strconv.Itoa(i+1) + "\n"
	}
	f["api"] = many
	if _, err := f.target(sshLogin{Host: "192.0.2.9"}); err == nil {
		t.Error("too many addresses were taken")
	}
	f["ca"] += otherCA(t, "")
	if _, err := f.target(sshLogin{Host: "192.0.2.9"}); err == nil {
		t.Error("two certificates were taken")
	}
}

// otherCA is what the machine of another cluster prints.
func otherCA(t *testing.T, api string) string {
	kev, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer kev.Close()
	return "== cv uid\n0\n== cv ca\n" + string(kev.CA()) + "\n== cv unit\n" + kevaso.Unit("control-plane --name a --internal-ip 192.0.2.7 --cluster home") + "\n== cv api\n" + api + "\n== cv end\n"
}
