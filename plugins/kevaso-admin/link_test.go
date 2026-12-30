//go:build fakes

package kevasoadmin_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Kevaso's tab signs in with an invite Kevaso Admin makes, after one approval.
func TestSignInWithKevasoAdmin(t *testing.T) {
	requireWasip1(t)
	home := t.TempDir()
	t.Setenv("HOME", home)
	h := newEngineHarness(t)
	ctx := context.Background()
	kevasoRoot := filepath.Join(filepath.Dir(pluginRoot(t)), "kevaso")
	h.dists["kevaso"] = t.TempDir()
	runMakeDist(t, kevasoRoot, h.dists["kevaso"])
	h.daemons["kevaso"] = buildDaemon(t, kevasoRoot, "kvod")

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
	install := func(plugin string) { t.Helper(); h.install("prod", plugin) }
	event := func(plugin string, ev protocol.UIParams) string {
		t.Helper()
		v, err := h.eng.PluginEvent(ctx, "prod", plugin, ev)
		must(err)
		assertNoSecret(t, h, "prod", v)
		return string(v)
	}
	view := func(plugin string) string {
		t.Helper()
		v, err := h.eng.PluginView(ctx, "prod", plugin)
		must(err)
		assertNoSecret(t, h, "prod", v)
		if strings.Contains(string(v), "kvi_") {
			t.Fatal("an invite code in a view")
		}
		return string(v)
	}
	text := func(s string) protocol.UIValue {
		v, err := protocol.NewStringValue(s)
		must(err)
		return v
	}
	link := func(cluster, user, role string) string {
		t.Helper()
		return event("kevaso", protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-link", Values: map[string]protocol.UIValue{
			"kevaso-link-cluster": text(cluster), "kevaso-link-user": text(user), "kevaso-link-role": text(role)}})
	}
	signInAdmin := func() {
		t.Helper()
		h.signIn("prod", "home")
	}
	made := func() int { return len(h.kev.Bindings()) + len(h.kev.Invites()) }
	rules := func() string {
		t.Helper()
		list, err := h.eng.Rules("prod")
		must(err)
		raw, _ := json.Marshal(list)
		return string(raw)
	}

	// links counts the sign-ins with Kevaso Admin in the activity.
	links := func() (started, done, failed int) {
		t.Helper()
		entries, err := h.eng.Audit("prod", audit.Filter{})
		must(err)
		for _, e := range entries {
			switch e.Kind {
			case "kevaso.link.started":
				started++
			case "kevaso.link.done":
				done++
			case "kevaso.link.failed":
				failed++
			}
		}
		return
	}

	unlock()
	install("kevaso")
	// Kevaso alone: as if the other plugin did not exist.
	if v := view("kevaso"); strings.Contains(v, "Kevaso Admin") || strings.Contains(v, "kevaso-link") {
		t.Fatalf("Kevaso alone: %s", v)
	}
	if v := link("home", "ann", "viewer"); !strings.Contains(v, "not signed in to that cluster") {
		t.Fatalf("Kevaso alone: %s", v)
	}
	install(id)
	h.withKey("prod")
	if v := view("kevaso"); strings.Contains(v, "kevaso-link") {
		t.Fatalf("Kevaso Admin is not signed in: %s", v)
	}
	signInAdmin()
	click := func(id string) string {
		return event("kevaso", protocol.UIParams{Kind: protocol.UIClick, ID: id})
	}
	click("kevaso-close") // and forget what the failed one had
	if v := view("kevaso"); !strings.Contains(v, "kevaso-link") || !strings.Contains(v, "Use an invite instead") ||
		proposed(v) == "" || !strings.Contains(v, `"value":"home"`) || strings.Contains(v, "kevaso-line") {
		t.Fatalf("no offer that needs no typing: %s", v)
	}
	// The login line is the second choice, and Cancel leads back.
	if v := click("kevaso-invite"); !strings.Contains(v, "kevaso-line") || strings.Contains(v, "kevaso-link") {
		t.Fatalf("with an invite: %s", v)
	}
	if v := click("kevaso-close"); strings.Contains(v, "kevaso-line") || !strings.Contains(v, "kevaso-link") {
		t.Fatalf("back again: %s", v)
	}
	people := h.kev.People()
	own := people[slices.IndexFunc(people, func(p kevaso.Person) bool { return p.Name != "root" })].Name
	// With several there is a menu.
	h.signIn("prod", "lab")
	if v := view("kevaso"); !strings.Contains(v, `{"label":"home","value":"home"},{"label":"lab","value":"lab"}`) {
		t.Fatalf("no menu: %s", v)
	}
	h.submitOut("prod", "lab")
	view("kevaso")

	// Nothing is asked for what cannot be.
	asked := len(h.bio.Requests())
	for _, bad := range [][3]string{{"home", "ann", "admin"}, {"home", "ann", ""}, {"home", "", "viewer"}, {"home", "system:ann", "viewer"},
		{"home", "ann, an administrator", "viewer"}, {"home", strings.Repeat("a", 41), "viewer"}, {"home", own, "viewer"}, {"work", "ann", "viewer"}} {
		if v := link(bad[0], bad[1], bad[2]); !strings.Contains(v, `"level":"error"`) {
			t.Errorf("%q: %s", bad, v)
		}
	}
	if n := len(h.bio.Requests()); n != asked || made() != 0 {
		t.Fatalf("%d prompts, %d things made", n-asked, made())
	}

	// Turned down.
	must(h.bio.Script(biometric.Cancelled))
	if v := link("home", "ann", "viewer"); !strings.Contains(v, "not approved") || made() != 0 {
		t.Fatalf("turned down: %s", v)
	}
	reqs := h.bio.Requests()
	if why := reqs[len(reqs)-1].Reason; why != "Let the Kevaso Admin plugin invite user ann to cluster home as viewer, which can look at what runs there, in every namespace, and the Kevaso plugin sign in as ann in vault prod." {
		t.Fatalf("the approval: %s", why)
	}

	// Kevaso Admin signs out while the person looks at the approval.
	must(h.bio.SetOnPrompt(func(r biometric.Request) {
		if strings.Contains(r.Reason, "invite user") {
			_, _ = h.eng.PluginEvent(ctx, "prod", id, protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-out:home"})
		}
	}))
	h.approve(1)
	if v := link("home", "ann", "viewer"); !strings.Contains(v, "not signed in to that cluster") || made() != 0 {
		t.Fatalf("signed out meanwhile: %s", v)
	}
	must(h.bio.SetOnPrompt(nil))
	signInAdmin()

	// The vault locks while the person looks at the approval.
	locked := make(chan error, 1)
	must(h.bio.SetOnPrompt(func(r biometric.Request) {
		if strings.Contains(r.Reason, "invite user") {
			locked <- h.eng.Lock("prod")
		}
	}))
	h.approve(1)
	_, _ = h.eng.PluginEvent(ctx, "prod", "kevaso", protocol.UIParams{Kind: protocol.UISubmit, ID: "kevaso-link", Values: map[string]protocol.UIValue{
		"kevaso-link-cluster": text("home"), "kevaso-link-user": text("ann"), "kevaso-link-role": text("viewer")}})
	must(<-locked)
	must(h.bio.SetOnPrompt(nil))
	if h.bio.Queued() > 0 { // the prompt was withdrawn before it was answered
		t.Logf("%d approvals not used", h.bio.Queued())
	} else {
		h.approve(1)
	}
	must(h.eng.Unlock(ctx, "prod", "unlock prod", 0))
	if made() != 0 {
		t.Fatalf("an invite after the lock: %v", h.kev.Bindings())
	}
	waitUntil(t, func() bool { return strings.Contains(view("kevaso"), "kevaso-link") })

	// One approval, with the kvoadm switch off.
	asked = len(h.bio.Requests())
	h.approve(1)
	hold := make(chan struct{})
	free := sync.OnceFunc(func() { close(hold) })
	defer free()
	h.mu.Lock()
	h.hold = hold
	h.mu.Unlock()
	link("home", "Ann-", "viewer") // a name is made valid
	// Another one while Kevaso is at it: refused, and nothing asked.
	if v := link("home", "bob", "viewer"); !strings.Contains(v, "Kevaso is still busy") {
		t.Fatalf("while busy: %s", v)
	}
	free()
	waitUntil(t, func() bool {
		return strings.Contains(view("kevaso"), `"cluster":"home","role":"viewer","state":"Signed in","user":"ann"`)
	})
	if n := len(h.bio.Requests()) - asked; n != 1 {
		t.Fatalf("%d approvals", n)
	}
	if b := h.kev.Bindings()["clusterrolebindings/ann-clusterrole-viewer"]; len(h.kev.Bindings()) != 1 || b.User != "ann" || b.Role != "viewer" || len(h.kev.Invites()) != 0 {
		t.Fatalf("%v", h.kev.Bindings())
	}
	if strings.Contains(view("kevaso"), `"level":"error"`) || len(clustersD(home)) != 0 {
		t.Fatal(view("kevaso"))
	}
	// The app writes the end down after the tab shows the cluster.
	waitUntil(t, func() bool {
		_, done, failed := links()
		return done+failed > 0
	})
	started, done, failed := links()
	if started != 1 || done != 1 || failed != 0 {
		t.Fatalf("the activity: %d started, %d done, %d failed", started, done, failed)
	}
	// Only a cluster that Kevaso is not signed in to is offered.
	add := func() string {
		return event("kevaso", protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-add"})
	}
	if v := add(); strings.Contains(v, "kevaso-link") {
		t.Fatalf("offered again: %s", v)
	}
	h.signIn("prod", "lab")
	asked++
	view("kevaso")
	if v := add(); !strings.Contains(v, `"options":[{"label":"lab","value":"lab"}]`) {
		t.Fatalf("the second cluster: %s", v)
	}
	h.submitOut("prod", "lab")
	view("kevaso")
	// A second one there would replace it: refused, and nothing asked.
	if v := link("home", "bob", "viewer"); !strings.Contains(v, "sign out of it first") || len(h.bio.Requests()) != asked+1 {
		t.Fatalf("over a sign-in: %s", v)
	}
	// Kevaso Admin signs out: the address stays open for Kevaso.
	event(id, protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-admin-out:home"})
	if v := view("kevaso"); strings.Contains(v, "kevaso-link") || !strings.Contains(rules(), clusterHost) {
		t.Fatalf("Kevaso Admin signed out: %s", v)
	}
	event("kevaso", protocol.UIParams{Kind: protocol.UIClick, ID: "kevaso-out:home"})
	if strings.Contains(rules(), clusterHost) {
		t.Fatalf("the address outlived both: %s", rules())
	}

	// The sign-in fails after the invite: the role goes, and the tab says what
	// is left.
	signInAdmin()
	h.kev.BreakLogins(true)
	view("kevaso")
	h.approve(1)
	link("home", "bob", "editor")
	waitUntil(t, func() bool {
		return strings.Contains(view("kevaso"), "Left in home: the user bob, without a sign-in")
	})
	waitUntil(t, func() bool { started, done, failed := links(); return started == 2 && done == 1 && failed == 1 })
	h.invites = append(h.invites, h.kev.Invites()...)
	assertNoSecret(t, h, "prod", json.RawMessage(view("kevaso")))
	if _, there := h.kev.Bindings()["clusterrolebindings/bob-clusterrole-editor"]; there {
		t.Fatal("the role stayed")
	}
	entries := ""
	for _, r := range h.kev.Requests() {
		if r.Method != "GET" && strings.HasPrefix(r.Path, "/admin/") && r.Cert == "" {
			entries += r.Path + " "
		}
	}
	if entries != "/admin/invites /admin/invites " {
		t.Fatalf("an administrator's requests: %s", entries)
	}
	if strings.Contains(rules(), `"kevaso"`) {
		t.Fatalf("Kevaso kept the address: %s", rules())
	}

	// Signed out and in again with another role: the name proposed is a new
	// one, as the last one still has its role in the cluster.
	h.kev.BreakLogins(false)
	click("kevaso-close")
	last := ""
	for _, role := range []string{"viewer", "editor", "cluster-admin"} {
		shown := map[string]string{"cluster-admin": "administrator"}[role]
		if shown == "" {
			shown = role
		}
		name := proposed(view("kevaso"))
		if name == "" || name == last || name != proposed(view("kevaso")) {
			t.Fatalf("proposed %q after %q", name, last)
		}
		h.approve(1)
		link("home", name, role)
		waitUntil(t, func() bool {
			return strings.Contains(view("kevaso"), `"cluster":"home","role":"`+shown+`","state":"Signed in","user":"`+name+`"`)
		})
		waitUntil(t, func() bool { return !strings.Contains(view("kevaso"), "Signing in…") })
		if v := view("kevaso"); strings.Contains(v, `"level":"warning"`) || strings.Contains(v, name+" is an administrator") != (role == "cluster-admin") {
			t.Fatalf("%s: %s", role, v)
		}
		if role == "cluster-admin" {
			break
		}
		click("kevaso-out:home")
		last = name
	}
	lastWhy := func() string {
		reqs := h.bio.Requests()
		return reqs[len(reqs)-1].Reason
	}
	if why := lastWhy(); !strings.Contains(why, "as cluster-admin, which can do anything there, and") || strings.Contains(why, "Terminal") {
		t.Fatalf("the approval of an administrator: %s", why)
	}
	// kvo in Terminal: its approval says what an administrator's sign-in adds,
	// and so does that of an administrator while it is on.
	h.approve(1)
	on := true
	if v := event("kevaso", protocol.UIParams{Kind: protocol.UIToggle, ID: "kevaso-terminal", On: &on}); !strings.Contains(v, "kvo ctx prod/home") {
		t.Fatalf("kvo in Terminal: %s", v)
	}
	if why := lastWhy(); !strings.HasSuffix(why, " As administrator in 1 of them, it can do anything there.") {
		t.Fatalf("the approval of kvo in Terminal: %s", why)
	}
	h.signIn("prod", "lab")
	view("kevaso")
	must(h.bio.Script(biometric.Cancelled))
	if link("lab", "ann", "cluster-admin"); !strings.HasSuffix(lastWhy(), " kvo in Terminal is on, so any program can too.") {
		t.Fatalf("the approval while kvo in Terminal is on: %s", lastWhy())
	}
}

// proposed is the user name in Kevaso's form.
func proposed(view string) string {
	return strings.Trim(regexp.MustCompile(`"vault-prod-[a-z2-7]{4}"`).FindString(view), `"`)
}
