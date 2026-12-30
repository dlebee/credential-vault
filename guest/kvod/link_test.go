//go:build fakes

package kvod

import (
	"bufio"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
)

// pair is a vault with both plugins: the test plays the supervisor between
// them, and the app.
type pair struct {
	*lab  // Kevaso
	admin *lab

	mu    sync.Mutex
	codes []string // every code that went over the link
	away  bool     // Kevaso Admin does not answer
}

func newPair(t *testing.T) *pair {
	t.Helper()
	p := &pair{admin: newAdminLab(t)}
	dir, err := os.MkdirTemp("/tmp", "kvod")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	p.lab = &lab{t: t, plugin: Plugin{Tool: "kvo", Tab: "Kevaso"}, kev: p.admin.kev, dir: dir, link: filepath.Join(dir, "link")}
	ln, err := net.Listen("unix", p.link)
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
			go p.relay(c)
		}
	}()
	p.start()
	return p
}

// relay does what guest/supervisor's integration socket does.
func (p *pair) relay(c net.Conn) {
	defer c.Close()
	line, err := bufio.NewReader(c).ReadBytes('\n')
	var req struct {
		ID       int
		To, Call string
		Params   json.RawMessage
	}
	if err != nil || json.Unmarshal(line, &req) != nil || req.To != "kevaso-admin" {
		return
	}
	p.mu.Lock()
	away := p.away
	p.mu.Unlock()
	if away {
		_ = json.NewEncoder(c).Encode(map[string]any{"id": req.ID, "error": map[string]any{"code": -32000, "message": "kevaso-admin is not running"}})
		return
	}
	var out map[string]any
	if err := p.admin.rpc("cv/kevaso/"+req.Call, req.Params, &out); err != nil {
		_ = json.NewEncoder(c).Encode(map[string]any{"id": req.ID, "error": map[string]any{"code": -32000, "message": "kevaso-admin: " + err.Error()}})
		return
	}
	if code, ok := out["code"].(string); ok {
		p.mu.Lock()
		p.codes = append(p.codes, code)
		p.mu.Unlock()
	}
	_ = json.NewEncoder(c).Encode(map[string]any{"id": req.ID, "result": out})
}

func (p *pair) grant(id, user, role string) error {
	p.t.Helper()
	return p.admin.rpc("grantInvite", map[string]any{"id": id, "name": "home", "user": user, "role": role, "ca": p.kev.Fingerprint()}, nil)
}

// with signs Kevaso in with the invite of a grant, and returns how it went.
func (p *pair) with(id, name, user, ca string) string {
	p.t.Helper()
	return p.withRole(id, name, user, ca, "viewer")
}

func (p *pair) withRole(id, name, user, ca, role string) string {
	p.t.Helper()
	var err error
	p.wait("the check that status may have started", func() bool {
		err = p.rpc("signInWith", map[string]any{"id": id, "name": name, "servers": []string{p.kev.Addr()}, "ca": ca, "user": user, "role": role}, nil)
		return err == nil || err.Error() != errBusy.Error()
	})
	if err != nil {
		return err.Error()
	}
	var st status
	p.wait("the sign-in", func() bool { st = p.status(); return !st.Busy })
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, code := range p.codes {
		raw, _ := json.Marshal([]any{st, p.admin.status()})
		if strings.Contains(string(raw), code) || strings.Contains(string(raw), invitePrefix) {
			p.t.Fatalf("a status holds an invite code: %s", raw)
		}
	}
	return st.Error
}

func TestLink(t *testing.T) {
	p := newPair(t)
	// It does not need the kvoadm switch.
	if err := p.admin.rpc("macSwitch", map[string]any{"on": false}, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.grant("one", "ann", "viewer"); err != nil {
		t.Fatal(err)
	}
	if why := p.with("one", "home", "ann", p.kev.Fingerprint()); why != "" {
		t.Fatal(why)
	}
	st := p.status()
	if len(st.Clusters) != 1 || st.Clusters[0].User != "ann" || st.Clusters[0].Role != "viewer" || st.Clusters[0].Admin {
		t.Fatalf("%+v", st)
	}
	if b := p.kev.Bindings(); len(b) != 1 || b["clusterrolebindings/ann-clusterrole-viewer"] != (kevaso.Binding{User: "ann", Role: "viewer"}) {
		t.Fatalf("%v", b)
	}
	if len(p.kev.Invites()) != 0 || len(p.codes) != 1 {
		t.Fatal("not one invite, used")
	}
	if st.Link != "one" {
		t.Fatalf("the end of %q is told", st.Link)
	}
	// It does not take the place of a sign-in.
	if err := p.rpc("signInWith", map[string]any{"id": "x", "name": "home", "servers": []string{p.kev.Addr()}, "ca": p.kev.Fingerprint(), "user": "ann", "role": "viewer"}, nil); err == nil || !strings.Contains(err.Error(), "sign out of it first") {
		t.Fatalf("over a sign-in: %v", err)
	}
	signOut := func() {
		t.Helper()
		if err := p.rpc("signOut", map[string]string{"name": "home"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	signOut()
	// A grant is good for one invite, and its sign-in is over.
	if why := p.with("one", "home", "ann", p.kev.Fingerprint()); why != "nobody approved this invite" {
		t.Fatalf("again: %q", why)
	}
	// The same user again, with the same role: nothing new in the cluster.
	if err := p.grant("two", "ann", "viewer"); err != nil {
		t.Fatal(err)
	}
	if why := p.with("two", "home", "ann", p.kev.Fingerprint()); why != "" || len(p.kev.Bindings()) != 1 || p.kev.Sessions() != 2 {
		t.Fatalf("%s, %v, %d sessions", why, p.kev.Bindings(), p.kev.Sessions())
	}
	for _, r := range p.kev.Requests() {
		if r.Method == "POST" && r.Path == "/admin/invites" && r.Header.Get("Content-Type") != "application/json" {
			t.Fatalf("%+v", r)
		}
	}
}

// An administrator is taken when the app granted one, and only then.
func TestLinkAdministrator(t *testing.T) {
	p := newPair(t)
	if err := p.grant("boss", "boss", "cluster-admin"); err != nil {
		t.Fatal(err)
	}
	if why := p.withRole("boss", "home", "boss", p.kev.Fingerprint(), "cluster-admin"); why != "" {
		t.Fatal(why)
	}
	if st := p.status(); len(st.Clusters) != 1 || st.Clusters[0].User != "boss" || st.Clusters[0].Role != "cluster-admin" || !st.Clusters[0].Admin {
		t.Fatalf("%+v", st)
	}
	if b := p.kev.Bindings(); len(b) != 1 || b["clusterrolebindings/boss-clusterrole-cluster-admin"] != (kevaso.Binding{User: "boss", Role: "cluster-admin"}) {
		t.Fatalf("%v", b)
	}
	signOut := func() {
		t.Helper()
		if err := p.rpc("signOut", map[string]string{"name": "home"}, nil); err != nil {
			t.Fatal(err)
		}
	}
	signOut()
	// The two daemons were told different roles: nothing is kept, and a role
	// that was given goes.
	for _, c := range []struct{ user, granted, told, want string }{
		{"ann", "cluster-admin", "viewer", "for a cluster administrator"},
		{"bob", "viewer", "cluster-admin", "did not make bob an administrator"},
	} {
		if err := p.grant(c.user, c.user, c.granted); err != nil {
			t.Fatal(err)
		}
		if why := p.withRole(c.user, "home", c.user, p.kev.Fingerprint(), c.told); !strings.Contains(why, c.want) {
			t.Errorf("%s: %s", c.user, why)
		}
		if st := p.status(); len(st.Clusters) != 0 || len(p.kev.Bindings()) != 1 {
			t.Errorf("%s: %+v, %v", c.user, st, p.kev.Bindings())
		}
	}
}

func TestLinkNeedsAGrant(t *testing.T) {
	p := newPair(t)
	for _, call := range []string{callInvite, callInviteDone} {
		_ = p.admin.rpc("cv/kevaso/"+call, map[string]any{"id": "x", "cluster": "home", "user": "ann", "role": "editor"}, nil)
	}
	if err := p.admin.rpc("cv/kevaso/v1/invite", map[string]any{"id": ""}, nil); err == nil {
		t.Error("an invite without a grant")
	}
	for _, bad := range [][3]string{{"", "ann", "viewer"}, {"a", "ann", "admin"}, {"a", "ann", "Cluster-admin"}, {"a", "ann", ""}, {"a", "", "viewer"}, {"a", "Ann", "viewer"}, {"a", "system:ann", "viewer"}, {"a", "ann/../x", "viewer"}, {"a", "ann-", "viewer"}, {"a", strings.Repeat("a", 41), "viewer"}, {"a", "ann\n", "viewer"}} {
		if err := p.grant(bad[0], bad[1], bad[2]); err == nil {
			t.Errorf("%q was granted", bad)
		}
	}
	// Each daemon takes only its own side.
	if err := p.rpc("grantInvite", map[string]any{"id": "a", "name": "home", "user": "ann", "role": "viewer", "ca": p.kev.Fingerprint()}, nil); err == nil {
		t.Error("Kevaso took a grant")
	}
	if err := p.admin.rpc("signInWith", map[string]any{"id": "a", "name": "home", "servers": []string{p.kev.Addr()}, "ca": p.kev.Fingerprint(), "user": "ann", "role": "viewer"}, nil); err == nil {
		t.Error("Kevaso Admin took a sign-in")
	}
	// Taken back by the app, when Kevaso did not begin.
	if err := p.grant("dropped", "ann", "viewer"); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.rpc("dropInvite", map[string]any{"id": "dropped"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := p.admin.rpc("cv/kevaso/v1/invite", map[string]any{"id": "dropped"}, nil); err == nil {
		t.Error("an invite of a grant that was taken back")
	}
	// Too late.
	if err := p.grant("late", "ann", "viewer"); err != nil {
		t.Fatal(err)
	}
	g := p.admin.d.grant("late")
	g.until = g.until.Add(-2 * grantFor)
	if err := p.admin.rpc("cv/kevaso/v1/invite", map[string]any{"id": "late"}, nil); err == nil {
		t.Error("a late invite")
	}
	if len(p.kev.Bindings())+len(p.kev.Invites()) != 0 {
		t.Fatalf("%v %v", p.kev.Bindings(), p.kev.Invites())
	}
}

func TestLinkRefusesUsers(t *testing.T) {
	p := newPair(t)
	p.kev.AddUser("off", true)
	p.kev.AddUser("grouped", false, "kevaso:cluster-admins")
	p.kev.AddUser("team", false, "team")
	p.kev.Bind("clusterrolebindings", "x", "boss", "cluster-admin")
	p.kev.Bind("clusterrolebindings", "y", "ed", "editor")
	p.kev.Bind("rolebindings", "z", "local", "admin")
	p.kev.Bind("clusterrolebindings", "new-clusterrole-viewer", "someone", "admin")
	before := len(p.kev.Bindings())
	for user, want := range map[string]string{"root": "own user", "off": "disabled user", "grouped": "in a group", "team": "in a group", "boss": "other rights", "ed": "other rights", "local": "other rights", "new": "another cluster role binding"} {
		if err := p.grant(user, user, "viewer"); err != nil {
			t.Fatal(err)
		}
		if why := p.with(user, "home", user, p.kev.Fingerprint()); !strings.Contains(why, want) || strings.Contains(why, "Left in") {
			t.Errorf("%s: %s", user, why)
		}
	}
	if len(p.kev.Bindings()) != before || len(p.kev.Invites()) != 0 || len(p.status().Clusters) != 0 {
		t.Fatalf("%v %v", p.kev.Bindings(), p.kev.Invites())
	}
}

func TestLinkFailures(t *testing.T) {
	p := newPair(t)
	wrong := "sha256:" + strings.Repeat("0", 64)
	// Another CA than Kevaso Admin's: no invite is asked for.
	if err := p.grant("ca", "ann", "viewer"); err != nil {
		t.Fatal(err)
	}
	if why := p.with("ca", "home", "ann", wrong); why == "" || strings.Contains(why, "Left in") {
		t.Fatal(why)
	}
	if p.admin.d.grant("ca") != nil {
		t.Error("the grant outlived its sign-in")
	}
	if err := p.admin.rpc("grantInvite", map[string]any{"id": "ca2", "name": "home", "user": "ann", "role": "viewer", "ca": wrong}, nil); err != nil {
		t.Fatal(err)
	}
	if why := p.with("ca2", "home", "ann", p.kev.Fingerprint()); !strings.Contains(why, "not signed in to home") {
		t.Fatal(why)
	}
	if len(p.kev.Bindings())+len(p.kev.Invites()) != 0 {
		t.Fatalf("%v %v", p.kev.Bindings(), p.kev.Invites())
	}
	// The sign-in fails after the invite was made.
	p.kev.BreakLogins(true)
	if err := p.grant("broken", "ann", "editor"); err != nil {
		t.Fatal(err)
	}
	why := p.with("broken", "home", "ann", p.kev.Fingerprint())
	if !strings.Contains(why, "Left in home: the user ann, without a sign-in; the invite, if it was not used") || strings.Contains(why, "binding") {
		t.Fatal(why)
	}
	if len(p.kev.Bindings()) != 0 || p.kev.Sessions() != 1 || len(p.status().Clusters) != 0 {
		t.Fatalf("%v, %d sessions", p.kev.Bindings(), p.kev.Sessions())
	}
	p.kev.BreakLogins(false)
	// What is left does not stand in the way of the next one.
	if err := p.grant("next", "ann", "editor"); err != nil {
		t.Fatal(err)
	}
	if why := p.with("next", "home", "ann", p.kev.Fingerprint()); why != "" {
		t.Fatal(why)
	}
	// Kevaso Admin is gone.
	p.mu.Lock()
	p.away = true
	p.mu.Unlock()
	if why := p.with("gone", "lab", "bob", p.kev.Fingerprint()); !strings.HasPrefix(why, "Kevaso Admin did not answer in this vault. Kevaso Admin did not say") {
		t.Fatal(why)
	}
}
