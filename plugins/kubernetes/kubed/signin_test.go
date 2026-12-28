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
	// RefuseToken is the reason it gives no token when asked for one,
	// while a check finds nothing wrong: a sign-in that has run out.
	RefuseToken string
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
	refuseToken := f.RefuseToken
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
	case refuseToken != "" && !p.Check:
		ans = credentialAnswer{Mine: true, Refused: refuseToken}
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

// refuseTokens changes RefuseToken while the provider may be asked.
func (f *fakeProvider) refuseTokens(why string) {
	f.mu.Lock()
	f.RefuseToken = why
	f.mu.Unlock()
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
	signs := &signIns{integ: in, now: time.Now}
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
	// Nor the folder the file gave for its command: only the name, and the
	// arguments the provider is asked about.
	if strings.Contains(string(stored), "/opt/anything") || !strings.Contains(string(stored), "command: cloud-login\n") || !strings.Contains(string(stored), "- --cluster") {
		t.Fatalf("stored kubeconfig:\n%s", stored)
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

// tokenProblemLab is a daemon with one cluster, "lab", whose provider
// refuses tokens with why while its checks pass (its sign-in ran out), and
// a request that already failed. clock moves the time the looks go by.
func tokenProblemLab(t *testing.T, why string) (d *daemon, front *httptest.Server, prov *fakeProvider, seen *seenRequests, clock *atomic.Int64) {
	t.Helper()
	seen = &seenRequests{}
	upstream := seen.server(t)
	prov = &fakeProvider{Numbered: true}
	d, front = importDaemon(t, prov)
	clock = &atomic.Int64{}
	clock.Store(time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC).Unix())
	d.signIns.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	if err := importFile(d, "lab", signInKubeconfig(clusterAddress(t, upstream))); err != nil {
		t.Fatal(err)
	}
	prov.refuseTokens(why)
	if got := getStatus(t, front.URL+"/lab/api"); got != "502 "+why+"\n" {
		t.Fatalf("%q", got)
	}
	if seen.all() != "" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	return d, front, prov, seen, clock
}

func statusText(t *testing.T, d *daemon) (text, level string) {
	t.Helper()
	res, rpcErr := d.status(context.Background())
	if rpcErr != nil {
		t.Fatal(rpcErr.Message)
	}
	m := res.(map[string]any)
	return m["text"].(string), m["level"].(string)
}

// waitAsks waits until the provider was asked for a token n times.
func waitAsks(t *testing.T, prov *fakeProvider, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); len(prov.ran()) < n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the provider was asked for a token %d times, want %d", len(prov.ran()), n)
		}
	}
}

// A provider that gives no token when the cluster is used, while its
// check finds nothing wrong (its sign-in ran out): the request is answered
// 502 with the provider's reason, the cluster's server gets nothing, and
// the tab's status shows the reason. A clean check does not take it away.
// Once the provider gives tokens again, the status clears by itself: a
// look asks for the token, and no request from kubectl is needed.
func TestProviderRefusalAtUseAnswers502WithItsReason(t *testing.T) {
	const why = "cloud-login could not get a token: sign in again from the Cloud CLI tab"
	d, front, prov, seen, clock := tokenProblemLab(t, why)
	// The first look shows the reason and asks for a token again, which
	// is refused again, now in other words.
	if text, level := statusText(t, d); level != "warning" || !strings.HasSuffix(text, " · lab: "+why) {
		t.Fatalf("status %q %s", text, level)
	}
	waitAsks(t, prov, 2)
	const later = "cloud-login could not get a token (code 7): sign in again from the Cloud CLI tab"
	prov.refuseTokens(later)
	clock.Add(61)
	statusText(t, d)
	waitAsks(t, prov, 3)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if text, _ := statusText(t, d); strings.HasSuffix(text, " · lab: "+later) {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the status does not show the newer reason")
		}
	}
	// A check that finds nothing wrong leaves it there, and asks no token.
	checks := len(prov.questions()) - len(prov.ran())
	d.signIns.noteCheck("lab", "")
	if text, level := statusText(t, d); level != "warning" || !strings.HasSuffix(text, " · lab: "+later) {
		t.Fatalf("after a clean check: status %q %s", text, level)
	}
	if n := len(prov.questions()) - len(prov.ran()); n != checks {
		t.Fatalf("the status made %d checks about a problem only a token can settle", n-checks)
	}

	// Signed in again in the provider's tab. Nobody uses kubectl: the next
	// look a minute later asks, and the one after it is clean.
	prov.refuseTokens("")
	clock.Add(61)
	if text, _ := statusText(t, d); !strings.HasSuffix(text, " · lab: "+later) {
		t.Fatalf("the look that starts the ask already shows its end: %q", text)
	}
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if text, level := statusText(t, d); level == "ready" && !strings.Contains(text, "lab:") {
			break
		}
		if time.Now().After(end) {
			t.Fatal("the status still shows the problem after the provider gave a token")
		}
	}
	if seen.all() != "" {
		t.Fatalf("the cluster was sent %q before any request", seen.all())
	}
	// The token that look fetched is the one the next request uses.
	asked := len(prov.ran())
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "200") || seen.all() != "Bearer issued-token-number-1" {
		t.Fatalf("%s, the cluster saw %q", got, seen.all())
	}
	// A cluster that works is not asked about for the status.
	before := len(prov.questions())
	clock.Add(600)
	statusText(t, d)
	time.Sleep(50 * time.Millisecond)
	if n := len(prov.questions()); n != before || len(prov.ran()) != asked {
		t.Fatalf("the status asked the provider %d more times for a cluster without a problem", n-before)
	}
}

// For a problem a token ask left, looks at the status ask for a token at
// most once a minute for the cluster.
func TestStatusAsksForATokenOnceAMinute(t *testing.T) {
	const why = "cloud-login could not get a token: sign in again from the Cloud CLI tab"
	d, _, prov, _, clock := tokenProblemLab(t, why)
	for i := 0; i < 10; i++ {
		statusText(t, d)
	}
	waitAsks(t, prov, 2) // the request, and one for all ten looks
	time.Sleep(100 * time.Millisecond)
	if n := len(prov.ran()); n != 2 {
		t.Fatalf("ten looks in one minute asked for a token %d times, want 1", n-1)
	}
	clock.Add(59)
	statusText(t, d)
	time.Sleep(100 * time.Millisecond)
	if n := len(prov.ran()); n != 2 {
		t.Fatalf("asked again after 59 seconds: %d", n)
	}
	clock.Add(2)
	for i := 0; i < 10; i++ {
		statusText(t, d)
	}
	waitAsks(t, prov, 3)
	time.Sleep(100 * time.Millisecond)
	if n := len(prov.ran()); n != 3 {
		t.Fatalf("looks in the second minute asked %d times, want 1", n-2)
	}
}

// The status answer does not wait for the provider: with one that takes
// long to give its token, the look returns at once with what is
// remembered, a request that comes meanwhile shares that one ask, and a
// later look shows the result.
func TestStatusDoesNotWaitForASlowProvider(t *testing.T) {
	const why = "cloud-login could not get a token: sign in again from the Cloud CLI tab"
	d, front, prov, seen, clock := tokenProblemLab(t, why)
	statusText(t, d)
	waitAsks(t, prov, 2)
	time.Sleep(50 * time.Millisecond) // that ask has ended
	prov.refuseTokens("")
	prov.hold = make(chan struct{})
	clock.Add(61)
	start := time.Now()
	text, level := statusText(t, d)
	if took := time.Since(start); took > time.Second {
		t.Fatalf("the status waited %s for the provider", took)
	}
	if level != "warning" || !strings.HasSuffix(text, " · lab: "+why) {
		t.Fatalf("status while the provider is asked: %q %s", text, level)
	}
	waitAsks(t, prov, 3)
	done := make(chan string, 1)
	go func() { done <- getStatus(t, front.URL+"/lab/api") }()
	time.Sleep(100 * time.Millisecond)
	if n := len(prov.ran()); n != 3 {
		t.Fatalf("a request beside the look's ask made the provider sign in again: %d asks", n)
	}
	close(prov.hold)
	if got := <-done; !strings.HasPrefix(got, "200") || seen.all() != "Bearer issued-token-number-1" {
		t.Fatalf("%s, the cluster saw %q", got, seen.all())
	}
	if text, level := statusText(t, d); level != "ready" || strings.Contains(text, "lab:") {
		t.Fatalf("status after the token came: %q %s", text, level)
	}
}

// A problem a check reported (a tool that is not added yet) is asked about
// again by a look at the status, but at most once a minute for a cluster,
// and it goes when the check comes back clean.
func TestStatusAsksAboutACheckProblemOnceAMinute(t *testing.T) {
	prov := &fakeProvider{Problem: "cloud-login is missing: add it from the Cloud CLI tab"}
	d, _ := importDaemon(t, prov)
	var clock atomic.Int64
	clock.Store(time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC).Unix())
	d.signIns.now = func() time.Time { return time.Unix(clock.Load(), 0) }
	for _, name := range []string{"lab", "lab-2"} {
		if err := importFile(d, name, signInKubeconfig("https://"+name+".clusters.example")); err != nil {
			t.Fatal(err)
		}
	}
	status := func() string {
		t.Helper()
		res, rpcErr := d.status(context.Background())
		if rpcErr != nil {
			t.Fatal(rpcErr.Message)
		}
		return res.(map[string]any)["text"].(string)
	}
	asked := len(prov.questions()) // the two checks of the imports
	for i := 0; i < 5; i++ {
		if text := status(); !strings.Contains(text, "lab: cloud-login is missing") || !strings.Contains(text, "(and 1 more cluster)") {
			t.Fatalf("status %q", text)
		}
	}
	if n := len(prov.questions()) - asked; n != 2 {
		t.Fatalf("five looks in one minute asked the provider %d times, want once for each of the two clusters", n)
	}
	// Added in the provider's tab. Within the minute the line is the old one.
	prov.Problem = ""
	if text := status(); !strings.Contains(text, "cloud-login is missing") {
		t.Fatalf("status %q", text)
	}
	clock.Add(61)
	if text := status(); strings.Contains(text, "missing") {
		t.Fatalf("a minute later: status %q", text)
	}
	if n := len(prov.questions()) - asked; n != 4 {
		t.Fatalf("asked %d times in all, want 4", n)
	}
	// Nothing to ask about any more.
	clock.Add(600)
	status()
	if n := len(prov.questions()) - asked; n != 4 {
		t.Fatalf("a cluster without a problem was asked about: %d asks", n)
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
			want := "502 no plugin in this vault can sign in for this cluster: add or update the plugin that signs in for it, or remove this cluster\n"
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
// A cluster whose recorded provider is not in the vault any more is never
// answered for by that plugin: the providers that are there now are asked,
// and the one that claims it is recorded.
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
	for _, name := range []string{"gone", "kept"} {
		if got := getStatus(t, front.URL+"/"+name+"/api"); !strings.HasPrefix(got, "200") {
			t.Fatalf("%s: %s", name, got)
		}
	}
	if asked := strings.Join(in.questions(), ","); asked != "to cloud-cli,to cloud-cli" {
		t.Fatalf("asked %q", asked)
	}
	if seen.all() != "Bearer token-from-cloud-cli,Bearer token-from-cloud-cli" {
		t.Fatalf("the cluster was sent %q", seen.all())
	}
	if m, _, err := st.get("gone"); err != nil || m.SignIn != "cloud-cli" {
		t.Fatalf("the new provider is not recorded: %+v %v", m, err)
	}
}

// twoProviders is a vault with two plugins that sign in for the same
// command. listed says which of them the supervisor lists now.
type twoProviders struct {
	first, second *fakeProvider
	listed        func() []string
}

func (p *twoProviders) Providers(_ context.Context, call string) ([]provider, error) {
	var out []provider
	for _, id := range p.listed() {
		out = append(out, provider{Plugin: id, Title: id})
	}
	return out, nil
}

func (p *twoProviders) Call(ctx context.Context, to, call string, params, out any) error {
	for _, f := range []*fakeProvider{p.first, p.second} {
		if f.id() == to {
			return f.Call(ctx, to, call, params, out)
		}
	}
	return fmt.Errorf("%q does not provide cv/kubernetes/%s", to, call)
}

// A recorded provider keeps its cluster while it is in the vault, also
// when it does not answer: no other plugin is asked then. Once it is not
// in the vault any more, the providers that are there are asked, and when
// none of them claims the cluster the record stays, the answer names the
// ways out, and the cluster works again when its provider is back.
func TestRecordedProviderGoneOrNotAnswering(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	server := clusterAddress(t, upstream)
	first := &fakeProvider{Plugin: "first-cli", Token: "token-of-the-first"}
	second := &fakeProvider{Plugin: "second-cli", Token: "token-of-the-second"}
	var listed atomic.Value
	listed.Store([]string{"first-cli", "second-cli"})
	in := &twoProviders{first: first, second: second, listed: func() []string { return listed.Load().([]string) }}
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	writeStored(t, st, clusterMeta{Name: "lab", Server: server, SignIn: "second-cli"}, signInKubeconfig(server))
	d := newTestDaemon(st, in)
	front := httptest.NewServer(d.proxy)
	defer front.Close()
	recorded := func() string {
		t.Helper()
		m, _, err := st.get("lab")
		if err != nil {
			t.Fatal(err)
		}
		return m.SignIn
	}

	// In the vault, but stopped: its error, and the other one is not asked.
	second.Err = fmt.Errorf("second-cli is not running")
	if got := getStatus(t, front.URL+"/lab/api"); got != "502 second-cli did not answer for this cluster's sign-in: second-cli is not running\n" {
		t.Fatalf("%q", got)
	}
	if len(first.questions()) != 0 || recorded() != "second-cli" {
		t.Fatalf("another provider was asked (%v) or recorded (%s)", first.questions(), recorded())
	}

	// Not in the vault, and nobody else claims this command.
	second.Err = nil
	first.Command = "other-login"
	listed.Store([]string{"first-cli"})
	if got := getStatus(t, front.URL+"/lab/api"); got != "502 "+errNoSignInAtUse.Error()+"\n" || !strings.Contains(got, "or remove this cluster") {
		t.Fatalf("%q", got)
	}
	if recorded() != "second-cli" {
		t.Fatalf("the record was lost: %s", recorded())
	}
	// Back (it was being updated): its cluster is its own again.
	listed.Store([]string{"first-cli", "second-cli"})
	if got := getStatus(t, front.URL+"/lab/api"); !strings.HasPrefix(got, "200") || seen.all() != "Bearer token-of-the-second" {
		t.Fatalf("%s, the cluster saw %q", got, seen.all())
	}
}

// What a provider answers after its cluster was removed is not written on
// a cluster that took the name since, even at the same address: neither
// its provider nor its entry for kubectl in the vault's shell.
func TestLateAnswerIsNotRecordedOnAnotherCluster(t *testing.T) {
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	const server = "https://lab.clusters.example"
	mine := &signInExec{Command: signInCommand, Args: []string{"token", "--tenant", "b"}}
	put := func(tenant string) kubeFile {
		t.Helper()
		raw := execKubeconfig(server, signInCommand, "get-token", "--tenant", tenant)
		if err := st.put(clusterMeta{Name: "lab", Server: server, SignIn: "cloud-cli", SignInExec: mine}, []byte(raw)); err != nil {
			t.Fatal(err)
		}
		_, k, err := st.get("lab")
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	old := put("a")
	if err := st.remove([]string{"lab"}); err != nil {
		t.Fatal(err)
	}
	now := put("b")
	st.setSignIn("lab", old, "other-cli", &signInExec{Command: signInCommand, Args: []string{"token", "--tenant", "a"}})
	if m, _, _ := st.get("lab"); m.SignIn != "cloud-cli" || !sameExec(m.SignInExec, mine) {
		t.Fatalf("a late answer for the removed cluster was recorded: %+v %+v", m, m.SignInExec)
	}
	// An answer for the cluster that is there is.
	st.setSignIn("lab", now, "other-cli", nil)
	if m, _, _ := st.get("lab"); m.SignIn != "other-cli" || m.SignInExec != nil {
		t.Fatalf("an answer for this cluster was not recorded: %+v", m)
	}
}

// A cluster a provider lists and hands over with a sign-in command that
// no plugin in the vault claims is not added, and the reason says what to
// do: the case of a provider from before the call. Nothing is stored.
func TestAddFromAListRefusesASignInNoPluginClaims(t *testing.T) {
	for name, signIn := range map[string]*fakeProvider{
		"no provider of the call":  nil,
		"a provider that refuses":  {Refuse: notCloudAddress},
		"a provider of another":    {Command: "other-login"},
		"a provider that takes it": {},
	} {
		in := &fakeIntegrations{kube: signInKubeconfig("https://prod.clusters.example"), signIn: signIn}
		st, err := openStore(t.TempDir(), nil)
		if err != nil {
			t.Fatal(err)
		}
		d := newTestDaemon(st, in)
		res, err := d.addClusters(context.Background(), []string{"cloud-cli|sub-a:rg-prod:cloud-prod"})
		switch name {
		case "a provider that takes it":
			if err != nil || len(st.list()) != 1 || st.list()[0].SignIn != "cloud-cli" {
				t.Fatalf("%s: %v %v, stored %+v", name, res, err, st.list())
			}
			continue
		case "a provider that refuses":
			if err == nil || err.Error() != "no cluster was added: cloud-prod: "+notCloudAddress {
				t.Fatalf("%s: %v", name, err)
			}
		default:
			if err == nil || err.Error() != "no cluster was added: cloud-prod: "+errNoSignIn.Error() {
				t.Fatalf("%s: %v", name, err)
			}
		}
		if len(st.list()) != 0 {
			t.Fatalf("%s: stored %+v", name, st.list())
		}
		if _, err := os.Stat(st.kubePath("cloud-prod")); err == nil {
			t.Fatalf("%s: a kubeconfig was written", name)
		}
	}
}

// lateProvider is a provider plugin the supervisor lists only from a
// moment on: it starts after kubed does.
type lateProvider struct {
	*fakeProvider
	from time.Time
}

func (l lateProvider) Providers(ctx context.Context, call string) ([]provider, error) {
	if time.Now().Before(l.from) {
		return nil, nil
	}
	return l.fakeProvider.Providers(ctx, call)
}

// The provider plugin may start after kubed: the first try after the
// start finds nobody, a later one finds it, and the cluster is claimed.
func TestStoredClusterIsClaimedByAProviderThatStartsLater(t *testing.T) {
	st, err := openStore(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	oldStyleStored(t, st, "old", "https://old.clusters.example", signInCommand, "get-token")
	prov := &fakeProvider{}
	d := newTestDaemon(st, lateProvider{fakeProvider: prov, from: time.Now().Add(150 * time.Millisecond)})
	d.claimStored(context.Background(), []time.Duration{10 * time.Millisecond, 400 * time.Millisecond})
	if m, _, err := st.get("old"); err != nil || m.SignIn != "cloud-cli" {
		t.Fatalf("not claimed at the later try: %+v %v", m, err)
	}
	if n := len(prov.questions()); n != 1 || len(prov.ran()) != 0 {
		t.Fatalf("the provider got %d questions, %d of them for a token", n, len(prov.ran()))
	}
	// Between the tries the status said why, and now it is clean.
	if got := d.checkSignIns(context.Background(), false); len(got) != 0 {
		t.Fatalf("problems after the claim: %+v", got)
	}
}

// The daemon itself asks after it starts: a cluster kept from a version
// that ran the command itself is claimed with nobody opening the tab or
// using it, and kubectl in the vault's shell gets its sign-in back.
func TestServeClaimsStoredClustersAfterItStarts(t *testing.T) {
	dir, err := os.MkdirTemp("/tmp", "cvk") // short, for the sockets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	state := filepath.Join(dir, "state")
	st, err := openStore(state, nil)
	if err != nil {
		t.Fatal(err)
	}
	oldStyleStored(t, st, "old", "https://old.clusters.example", signInCommand, "get-token")
	prov := &fakeProvider{}
	cfg := config{
		Vault:         "prod",
		ControlSocket: filepath.Join(dir, "c.sock"),
		KubeSocket:    filepath.Join(dir, "k.sock"),
		DataDir:       state,
		StateDir:      state,
		Now:           time.Now,
		Runner:        &fakeRunner{bins: map[string]bool{"kubectl": true}},
		Integrations:  prov,
		ClaimAfter:    []time.Duration{20 * time.Millisecond},
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- serve(ctx, cfg) }()
	waitFile(t, cfg.ControlSocket)
	defer stopDaemon(t, cancel, errc)
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		raw, _ := os.ReadFile(filepath.Join(state, "clusters.json"))
		if strings.Contains(string(raw), `"signIn": "cloud-cli"`) {
			break
		}
		if time.Now().After(end) {
			t.Fatalf("not claimed after the start:\n%s", raw)
		}
	}
	if len(prov.ran()) != 0 {
		t.Fatalf("a token was fetched: %v", prov.ran())
	}
	// The environment's own defaults ask a few times, seconds apart.
	fromEnv, err := configFromEnv(func(k string) string {
		return map[string]string{"CV_VAULT": "v", "CV_CONTROL_SOCKET": "c", "CV_CHANNEL_KUBECTL_SOCKET": "k", "CV_DATA_DIR": "d"}[k]
	})
	if err != nil || len(fromEnv.ClaimAfter) < 2 || fromEnv.ClaimAfter[0] > 5*time.Second {
		t.Fatalf("the daemon as the vault starts it: %v %v", fromEnv.ClaimAfter, err)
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
