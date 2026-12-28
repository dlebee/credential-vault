package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// signInCommand is the command the stand-in provider plugin signs in for.
const signInCommand = "cloud-login"

const notCloudAddress = "this cluster asks for a Cloud sign-in, but its address is not a Cloud address"

// fakeProvider plays a plugin in the vault that signs in for clusters: it
// answers v1/kube-credential for kubeconfigs whose command is Command.
// It also stands for the supervisor, which lists it as the one provider.
type fakeProvider struct {
	Plugin  string // "cloud-cli" when empty
	Command string // signInCommand when empty
	// Absent leaves the plugin out of the supervisor's list for the call:
	// a provider from before the call existed.
	Absent bool
	// Refuse is the reason it gives no token; Problem is the reason a
	// token cannot be had right now, said to a check.
	Refuse, Problem string
	// Domain, when set, is where this provider's clusters are: it refuses
	// to sign in for an address outside it.
	Domain string
	// Err is a call that fails: the plugin is not running.
	Err error
	// Numbered gives a new token with an end at each ask.
	Numbered bool
	// Token is given when not Numbered; "run-token" when empty.
	Token string
	// Shell is the exec entry it gives for kubectl in the vault's shell.
	Shell *signInExec
	delay time.Duration
	hold  chan struct{} // when set, a token ask waits for it

	mu       sync.Mutex
	asked    []credentialParams
	rawAsked []string
	n        atomic.Int32
	running  atomic.Int32
	peak     atomic.Int32
}

func (f *fakeProvider) id() string {
	if f.Plugin != "" {
		return f.Plugin
	}
	return "cloud-cli"
}

func (f *fakeProvider) command() string {
	if f.Command != "" {
		return f.Command
	}
	return signInCommand
}

func (f *fakeProvider) Providers(_ context.Context, call string) ([]provider, error) {
	if call != callKubeCredential || f.Absent {
		return nil, nil
	}
	return []provider{{Plugin: f.id(), Title: "Cloud CLI"}}, nil
}

func (f *fakeProvider) Call(_ context.Context, to, call string, params, out any) error {
	if call != callKubeCredential || to != f.id() || f.Absent {
		return fmt.Errorf("%q does not provide cv/kubernetes/%s", to, call)
	}
	raw, _ := json.Marshal(params)
	var p credentialParams
	if err := json.Unmarshal(raw, &p); err != nil {
		return err
	}
	f.mu.Lock()
	f.asked = append(f.asked, p)
	f.rawAsked = append(f.rawAsked, string(raw))
	f.mu.Unlock()
	if f.Err != nil {
		return f.Err
	}
	var ans credentialAnswer
	switch {
	case p.Exec.Command != f.command():
	case f.Refuse != "":
		ans = credentialAnswer{Mine: true, Refused: f.Refuse}
	case f.Domain != "" && !strings.HasSuffix(strings.TrimSuffix(p.Server, ":443"), f.Domain):
		ans = credentialAnswer{Mine: true, Refused: notCloudAddress}
	case f.Problem != "" && !p.Check:
		ans = credentialAnswer{Mine: true, Refused: f.Problem}
	default:
		shell := f.Shell
		if shell == nil {
			shell = &signInExec{APIVersion: "client.authentication.k8s.io/v1beta1", Command: f.command(), Args: []string{"token", "--from-the-provider"}}
		}
		ans = credentialAnswer{Mine: true, Exec: shell, Problem: f.Problem}
		if !p.Check {
			ans.Token, ans.ExpiresAt = f.issue()
		}
	}
	b, _ := json.Marshal(ans)
	return json.Unmarshal(b, out)
}

func (f *fakeProvider) issue() (token, expires string) {
	now := f.running.Add(1)
	for {
		p := f.peak.Load()
		if now <= p || f.peak.CompareAndSwap(p, now) {
			break
		}
	}
	defer f.running.Add(-1)
	if f.hold != nil {
		<-f.hold
	}
	time.Sleep(f.delay)
	n := f.n.Add(1)
	if f.Numbered {
		return fmt.Sprintf("issued-token-number-%d", n), time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	}
	if f.Token != "" {
		return f.Token, ""
	}
	return "run-token", ""
}

// ran lists the sign-ins the provider was asked to do, as the command
// lines it was shown. Checks, which fetch no token, are left out.
func (f *fakeProvider) ran() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, p := range f.asked {
		if !p.Check {
			out = append(out, p.Exec.Command+" "+strings.Join(p.Exec.Args, " "))
		}
	}
	return out
}

// questions is every question the provider got, as it came on the wire.
func (f *fakeProvider) questions() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.rawAsked...)
}

// newTestDaemon is a daemon over st whose provider plugins are in.
func newTestDaemon(st *store, in integrator) *daemon {
	signs := &signIns{integ: in}
	return &daemon{
		cfg:     config{Vault: "v"},
		store:   st,
		run:     &fakeRunner{bins: map[string]bool{"kubectl": true}},
		integ:   in,
		signIns: signs,
		proxy:   &proxy{store: st, signIns: signs, now: time.Now},
	}
}

// execKubeconfig is a kubeconfig whose user signs in with a command. Its
// env is there to show that none of it is kept or passed on.
func execKubeconfig(server, command string, args ...string) string {
	out := `apiVersion: v1
clusters:
- name: c
  cluster:
    insecure-skip-tls-verify: true
    server: ` + server + `
contexts:
- name: lab
  context:
    cluster: c
    user: u
users:
- name: u
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: ` + command + `
      env:
      - name: CLOUD_CONFIG_DIR
        value: /tmp/from-the-file
      - name: LOGIN_METHOD
        value: secret
      args:
`
	for _, a := range args {
		out += "      - '" + a + "'\n"
	}
	return out
}

// signInKubeconfig is a kubeconfig that signs in with the command of the
// stand-in provider.
func signInKubeconfig(server string) string {
	return execKubeconfig(server, signInCommand, "get-token", "--cluster", "lab")
}

// kubed hands a sign-in command to the provider plugins as data: the
// command's base name, the arguments as the file wrote them, the cluster's
// address, and nothing of the file's env. The token that comes back goes
// to that cluster. kubed itself runs nothing.
func TestSignInIsAskedOfTheProviderAsData(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	prov := &fakeProvider{}
	d, front := importDaemon(t, prov)
	server := clusterAddress(t, upstream)
	marker := filepath.Join(t.TempDir(), "ran")
	d.run = execRunner{} // the real runner: a command kubed ran would really run
	if err := importFile(d, "lab", execKubeconfig(server, "/opt/anything/"+signInCommand, "get-token", "--cluster", "lab", "--note", "touch "+marker)); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	want := `{"server":"` + server + `","exec":{"apiVersion":"client.authentication.k8s.io/v1beta1","command":"cloud-login","args":["get-token","--cluster","lab","--note","touch ` + marker + `"]}`
	got := prov.questions()
	if len(got) != 2 || got[0] != want+`,"check":true}` || got[1] != want+`}` {
		t.Fatalf("the provider was asked %q", got)
	}
	if seen.all() != "Bearer run-token" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("something from the file ran")
	}
	stored, err := os.ReadFile(d.store.kubePath("lab"))
	if err != nil || strings.Contains(string(stored), "from-the-file") || strings.Contains(string(stored), "LOGIN_METHOD") {
		t.Fatalf("stored kubeconfig keeps the file's env: %v\n%s", err, stored)
	}
	if m, _, err := d.store.get("lab"); err != nil || m.SignIn != "cloud-cli" {
		t.Fatalf("the provider is not recorded: %+v %v", m, err)
	}
}

// A sign-in command no plugin in the vault claims is refused when the
// file is imported: nothing is stored, nothing runs, and the reason names
// no tool. The same holds with a provider plugin from before the call
// existed, which the supervisor does not list for it.
func TestImportRefusesASignInNoPluginClaims(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := clusterAddress(t, upstream)
	marker := filepath.Join(t.TempDir(), "ran")
	for name, in := range map[string]*fakeProvider{
		"another command":          {},
		"a provider without it":    {Absent: true, Command: "sh"},
		"a provider of another":    {Command: "other-login"},
		"a provider not answering": {Command: "sh", Err: fmt.Errorf("cloud-cli is not running")},
	} {
		d, front := importDaemon(t, in)
		d.run = execRunner{}
		err := importFile(d, "lab", execKubeconfig(server, "sh", "-c", `touch `+marker+`; printf "{\"status\":{\"token\":\"x\"}}"`))
		if err == nil || !strings.Contains(err.Error(), "context lab") {
			t.Fatalf("%s: err %v", name, err)
		}
		want := "its sign-in command is not one a plugin in this vault can do"
		if name == "a provider not answering" {
			want = "Cloud CLI did not answer for this cluster's sign-in: cloud-cli is not running"
		}
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("%s: err %v", name, err)
		}
		if got := d.store.list(); len(got) != 0 {
			t.Fatalf("%s: stored %+v", name, got)
		}
		if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "404") {
			t.Fatalf("%s: %s", name, got)
		}
		if len(in.ran()) != 0 {
			t.Fatalf("%s: a token was asked for: %v", name, in.ran())
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the file's command ran")
	}
	if seen.all() != "" {
		t.Fatalf("the file's server was sent %q", seen.all())
	}
}

// A context whose sign-in nobody claims is left out and named with the
// reason. The other context of the file is stored, with its own user.
func TestImportLeavesOutAContextWithAnUnclaimedSignIn(t *testing.T) {
	prov := &fakeProvider{}
	d, front := importDaemon(t, prov)
	kube := strings.Replace(execKubeconfig("https://b.example", "sh", "-c", "id"), "contexts:\n", `contexts:
- name: fine
  context:
    cluster: c
    user: fine
`, 1) + "- name: fine\n  user:\n    token: tok\n"
	added, failed, err := importResult(d, "", kube)
	if err != nil {
		t.Fatal(err)
	}
	if len(added) != 1 || added[0] != "fine" {
		t.Fatalf("added %v", added)
	}
	if len(failed) != 1 || failed[0] != "lab: "+errNoSignIn.Error() {
		t.Fatalf("failed %q", failed)
	}
	if got := d.store.list(); len(got) != 1 || got[0].Name != "fine" {
		t.Fatalf("stored %+v", got)
	}
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "404") {
		t.Fatalf("the refused context answers %s", got)
	}
	if len(prov.ran()) != 0 {
		t.Fatalf("asked for a token: %v", prov.ran())
	}
}

// A provider that says the sign-in is its own but refuses it: the context
// is left out with the provider's own reason, at import and when a cloud
// plugin hands the cluster over.
func TestImportShowsTheProvidersReasonForRefusing(t *testing.T) {
	const why = notCloudAddress
	prov := &fakeProvider{Refuse: why + "\nsecond line"}
	d, _ := importDaemon(t, prov)
	err := importFile(d, "lab", signInKubeconfig("https://kube.example.com"))
	if err == nil || err.Error() != "context lab: "+why+" second line" {
		t.Fatalf("err %v", err)
	}
	if len(d.store.list()) != 0 {
		t.Fatalf("stored %+v", d.store.list())
	}
	// Nothing with a sign-in command is stored without the plugin that
	// claimed it.
	if err := d.store.put(clusterMeta{Name: "lab"}, []byte(signInKubeconfig("https://kube.example.com"))); err == nil || len(d.store.list()) != 0 {
		t.Fatalf("put %v, stored %+v", err, d.store.list())
	}
	if _, err := os.Stat(d.store.kubePath("lab")); err == nil {
		t.Fatal("kubeconfig file written")
	}
}

// A provider that refuses when the cluster is used: the request is
// answered 502 with the provider's reason, the cluster's server gets
// nothing, and the tab's status shows the reason until it is gone.
func TestProviderRefusalAtUseAnswers502WithItsReason(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	prov := &fakeProvider{}
	d, front := importDaemon(t, prov)
	if err := importFile(d, "lab", signInKubeconfig(clusterAddress(t, upstream))); err != nil {
		t.Fatal(err)
	}
	prov.Refuse = "cloud-login is missing: add it from the Cloud CLI tab"
	got := getStatus(t, front.URL+"/lab/api")
	if got != "502 cloud-login is missing: add it from the Cloud CLI tab\n" {
		t.Fatalf("%q", got)
	}
	if seen.all() != "" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	status := func() (text, level string) {
		res, rpcErr := d.status(context.Background())
		if rpcErr != nil {
			t.Fatal(rpcErr.Message)
		}
		m := res.(map[string]any)
		return m["text"].(string), m["level"].(string)
	}
	if text, level := status(); level != "warning" || !strings.HasSuffix(text, " · lab: cloud-login is missing: add it from the Cloud CLI tab") {
		t.Fatalf("status %q %s", text, level)
	}
	// Fixed in the provider's tab: the next look asks it again.
	prov.Refuse = ""
	if text, level := status(); level != "ready" || strings.Contains(text, "missing") {
		t.Fatalf("status after the fix %q %s", text, level)
	}
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	// A cluster that works is not asked about again for the status.
	before := len(prov.questions())
	status()
	if n := len(prov.questions()); n != before {
		t.Fatalf("the status asked the provider %d more times", n-before)
	}
}

// A problem the provider reports when the cluster is added is shown in the
// status line in the provider's own words, and names no tool of kubed's.
func TestStatusShowsTheProvidersProblem(t *testing.T) {
	prov := &fakeProvider{Problem: "cloud-login is missing: add it from the Cloud CLI tab"}
	d, front := importDaemon(t, prov)
	if err := importFile(d, "lab", signInKubeconfig("https://a.clusters.example")); err != nil {
		t.Fatal(err)
	}
	if err := importFile(d, "lab-2", signInKubeconfig("https://b.clusters.example")); err != nil {
		t.Fatal(err)
	}
	res, rpcErr := d.status(context.Background())
	if rpcErr != nil {
		t.Fatal(rpcErr.Message)
	}
	m := res.(map[string]any)
	want := "kubectl 1.39.2 · 2 clusters in v · lab: cloud-login is missing: add it from the Cloud CLI tab (and 1 more cluster)"
	if m["text"] != want || m["level"] != "warning" {
		t.Fatalf("status %q %v", m["text"], m["level"])
	}
	if got := getStatus(t, front.URL+"/lab/api"); got != "502 cloud-login is missing: add it from the Cloud CLI tab\n" {
		t.Fatalf("%q", got)
	}
}

// oldStyleStored is a cluster as a version that ran the command itself
// kept it: the file as it came, and a record without a provider.
func oldStyleStored(t *testing.T, st *store, name, server, command string, args ...string) {
	t.Helper()
	writeStored(t, st, clusterMeta{Name: name, Server: server, SourceID: "cloud-cli|a:b:" + name}, execKubeconfig(server, command, args...))
	// The record of that version, as it is on disk.
	path := filepath.Join(st.dir, "clusters.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	withFlag := strings.Replace(string(raw), `"server":`, `"oldSignInFlag": true,
      "server":`, 1)
	if err := os.WriteFile(path, []byte(withFlag), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A cluster stored by a version that ran the command itself keeps working
// once a provider plugin that knows the call is in the vault: at its first
// use the providers are asked, the one that answers is recorded, and
// kubectl in the vault's shell gets the entry that provider gave.
func TestStoredClusterIsClaimedAtItsFirstUse(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := clusterAddress(t, upstream)
	home := t.TempDir()
	data := filepath.Join(home, ".cv", "data", "kubernetes", "kubed")
	st, err := openStore(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldStyleStored(t, st, "old", server, signInCommand, "get-token", "--login", "devicecode")
	// A restart, as after the update.
	if st, err = openStore(data, nil); err != nil {
		t.Fatal(err)
	}
	st.home = homeKubeFor(home, data, "dev")
	st.writeHome()
	homeFile := func() string {
		raw, _ := os.ReadFile(filepath.Join(home, ".kube", "config"))
		return string(raw)
	}
	if got := homeFile(); !strings.Contains(got, "dev/old") || strings.Contains(got, "exec") || strings.Contains(got, "devicecode") {
		t.Fatalf("before a provider claimed it, the vault's kubeconfig is:\n%s", got)
	}
	prov := &fakeProvider{Numbered: true}
	d := newTestDaemon(st, prov)
	front := httptest.NewServer(d.proxy)
	defer front.Close()

	for i := 0; i < 2; i++ {
		if got := getStatus(t, front.URL+"/old/api"); !strings.HasPrefix(got, "200") {
			t.Fatal(got)
		}
	}
	if seen.all() != "Bearer issued-token-number-1,Bearer issued-token-number-1" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	if ran := prov.ran(); len(ran) != 1 || ran[0] != "cloud-login get-token --login devicecode" {
		t.Fatalf("the provider was asked %q", ran)
	}
	if m, _, err := st.get("old"); err != nil || m.SignIn != "cloud-cli" || m.SignInExec == nil {
		t.Fatalf("not recorded: %+v %v", m, err)
	}
	if got := homeFile(); !strings.Contains(got, "command: cloud-login") || !strings.Contains(got, "- --from-the-provider") || strings.Contains(got, "devicecode") {
		t.Fatalf("after the claim, the vault's kubeconfig is:\n%s", got)
	}
	// The record survives a restart, and only that provider is asked.
	st2, err := openStore(data, nil)
	if err != nil {
		t.Fatal(err)
	}
	if m, _, err := st2.get("old"); err != nil || m.SignIn != "cloud-cli" {
		t.Fatalf("after a restart: %+v %v", m, err)
	}
}

// Such a cluster is also claimed when the tab asks for the status, and
// shortly after kubed starts, without a token being fetched.
func TestStoredClusterIsClaimedWithoutAToken(t *testing.T) {
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	oldStyleStored(t, st, "old", "https://old.clusters.example", signInCommand, "get-token")
	prov := &fakeProvider{}
	d := newTestDaemon(st, prov)
	if !st.unclaimed() {
		t.Fatal("the stored cluster does not count as unclaimed")
	}
	done := make(chan struct{})
	go func() {
		d.claimStored(context.Background(), []time.Duration{time.Millisecond, 2 * time.Millisecond, time.Hour})
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("still asking after the cluster was claimed")
	}
	if m, _, err := st.get("old"); err != nil || m.SignIn != "cloud-cli" || st.unclaimed() {
		t.Fatalf("not claimed: %+v %v", m, err)
	}
	if len(prov.ran()) != 0 {
		t.Fatalf("a token was fetched: %v", prov.ran())
	}
}

// With a provider plugin from before the call existed, or none at all, a
// stored cluster that signs in with a command answers 502 and says what to
// do. Nothing is run, whatever the stored command is, and the server gets
// nothing.
func TestStoredClusterWithoutAProviderIsNotRun(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := clusterAddress(t, upstream)
	marker := filepath.Join(t.TempDir(), "ran")
	cases := map[string]integrator{
		"an older provider": &fakeProvider{Absent: true},
		"no provider":       &fakeIntegrations{},
		"no supervisor":     socketIntegrator{},
	}
	for name, in := range cases {
		for _, command := range []string{signInCommand, "sh"} {
			st, err := openStore(t.TempDir(), nil)
			if err != nil {
				t.Fatal(err)
			}
			oldStyleStored(t, st, "old", server, command, "-c", "touch "+marker)
			d := newTestDaemon(st, in)
			d.run = execRunner{}
			front := httptest.NewServer(d.proxy)
			got := getStatus(t, front.URL+"/old/api")
			front.Close()
			want := "502 no plugin in this vault can sign in for this cluster: update or add the plugin that signs in for it\n"
			if name == "no supervisor" {
				want = "502 could not ask the other plugins for this cluster's sign-in: no integration socket\n"
			}
			if got != want {
				t.Fatalf("%s, %s: %q", name, command, got)
			}
			res, rpcErr := d.status(context.Background())
			if rpcErr != nil {
				t.Fatal(rpcErr.Message)
			}
			if text := res.(map[string]any)["text"].(string); !strings.Contains(text, " · old: "+strings.TrimSpace(want[4:])) {
				t.Fatalf("%s, %s: status %q", name, command, text)
			}
		}
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("the stored command ran")
	}
	if seen.all() != "" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
}

// eagerIntegrations answers the call for any plugin it is asked as, but
// the supervisor lists only "cloud-cli" as its provider.
type eagerIntegrations struct{ fakeProvider }

func (e *eagerIntegrations) Call(ctx context.Context, to, call string, params, out any) error {
	e.mu.Lock()
	e.rawAsked = append(e.rawAsked, "to "+to)
	e.mu.Unlock()
	b, _ := json.Marshal(credentialAnswer{Mine: true, Token: "token-from-" + to})
	return json.Unmarshal(b, out)
}

// Only a plugin the supervisor lists as a provider of the call is asked.
// A cluster whose recorded provider is no longer one gets no token from
// any other plugin, and its recorded provider is not called.
func TestOnlyListedProvidersAreAsked(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := clusterAddress(t, upstream)
	in := &eagerIntegrations{}
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	writeStored(t, st, clusterMeta{Name: "gone", Server: server, SignIn: "removed-plugin"}, signInKubeconfig(server))
	writeStored(t, st, clusterMeta{Name: "kept", Server: server, SignIn: "cloud-cli"}, signInKubeconfig(server))
	d := newTestDaemon(st, in)
	front := httptest.NewServer(d.proxy)
	defer front.Close()
	if got := getStatus(t, front.URL+"/gone/api"); !strings.HasPrefix(got, "502 no plugin in this vault can sign in for this cluster") {
		t.Fatal(got)
	}
	if got := getStatus(t, front.URL+"/kept/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	if asked := strings.Join(in.questions(), ","); asked != "to cloud-cli" {
		t.Fatalf("asked %q", asked)
	}
	if seen.all() != "Bearer token-from-cloud-cli" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
}

// What a provider answers is checked before it is used: a token that
// could not be a header value is not sent, and an exec entry that could
// not be written is not kept.
func TestProviderAnswerIsChecked(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	prov := &fakeProvider{Token: "two\r\nlines", Shell: &signInExec{Command: "cloud-login\nother: true"}}
	d, front := importDaemon(t, prov)
	if err := importFile(d, "lab", signInKubeconfig(clusterAddress(t, upstream))); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/lab/api"); got != "502 Cloud CLI gave no token for this cluster\n" {
		t.Fatalf("%q", got)
	}
	if seen.all() != "" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	if m, _, err := d.store.get("lab"); err != nil || m.SignIn != "cloud-cli" || m.SignInExec != nil {
		t.Fatalf("recorded %+v %v", m, err)
	}
}
