//go:build fakes

package kvod

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/kevaso"
)

type lab struct {
	t      *testing.T
	plugin Plugin
	kev    *kevaso.Server
	d      *daemon
	dir    string
	stop   func()
	link   string           // the integration socket, for the Kevaso plugin
	front  *httptest.Server // the kvo channel, as the app passes it on
}

func newLab(t *testing.T) *lab {
	t.Helper()
	return newLabOf(t, Plugin{Tool: "kvo", Tab: "Kevaso"})
}

func newLabOf(t *testing.T, p Plugin) *lab {
	t.Helper()
	kev, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = kev.Close() })
	dir, err := os.MkdirTemp("/tmp", "kvod") // a short path, for the sockets
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	l := &lab{t: t, plugin: p, kev: kev, dir: dir}
	l.start()
	return l
}

func (l *lab) start() {
	l.t.Helper()
	env := map[string]string{"CV_VAULT": "dev", "CV_DATA_DIR": filepath.Join(l.dir, "data"), "CV_INTEGRATION_SOCKET": l.link, "HOME": filepath.Join(l.dir, "home")}
	for k, f := range map[string]string{"CV_CONTROL_SOCKET": "control", "CV_CHANNEL_" + strings.ToUpper(l.plugin.Tool) + "_SOCKET": "kvo", "CV_CHANNEL_SECRET_SOCKET": "secret"} {
		env[k] = filepath.Join(l.dir, f)
	}
	d, err := newDaemon(l.plugin, func(k string) string { return env[k] })
	if err != nil {
		l.t.Fatal(err)
	}
	d.mac.wait = 50 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.serve(ctx); d.finish(5 * time.Second) }()
	l.d = d
	l.stop = func() {
		cancel()
		if err := <-done; err != nil {
			l.t.Errorf("serve: %v", err)
		}
	}
	l.t.Cleanup(cancel)
	l.wait("the sockets", func() bool {
		for _, f := range []string{"control", "kvo", "secret"} {
			c, err := net.Dial("unix", filepath.Join(l.dir, f))
			if err != nil {
				return false
			}
			_ = c.Close()
		}
		return true
	})
}

func (l *lab) wait(what string, ok func() bool) {
	l.t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	l.t.Fatalf("timed out waiting for %s", what)
}

func (l *lab) rpc(method string, params any, out any) error {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "control"))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_ = json.NewEncoder(c).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	var resp struct {
		Result json.RawMessage
		Error  *rpcError
	}
	for r := bufio.NewReader(c); resp.Result == nil && resp.Error == nil; { // past notifications
		line, err := r.ReadBytes('\n')
		if err != nil {
			l.t.Fatal(err)
		}
		l.noSecret(method, string(line))
		if err := json.Unmarshal(line, &resp); err != nil {
			l.t.Fatal(err)
		}
	}
	if resp.Error != nil {
		return fmt.Errorf("%s", resp.Error.Message)
	}
	if out != nil {
		if err := json.Unmarshal(resp.Result, out); err != nil {
			l.t.Fatal(err)
		}
	}
	return nil
}

func (l *lab) noSecret(where, text string) {
	l.t.Helper()
	for _, s := range l.kev.Secrets() {
		if strings.Contains(text, s) {
			l.t.Fatalf("%s holds a token: %s", where, text)
		}
	}
}

func (l *lab) secret(value string) bool {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "secret"))
	if err != nil {
		l.t.Fatal(err)
	}
	defer c.Close()
	_ = binary.Write(c, binary.BigEndian, uint32(len(value)))
	_, _ = io.WriteString(c, value)
	b, _ := io.ReadAll(c)
	return string(b) == "ok\n"
}

func (l *lab) status() status {
	l.t.Helper()
	var st status
	if err := l.rpc("status", nil, &st); err != nil {
		l.t.Fatal(err)
	}
	return st
}

// signIn signs in to the fake as name and returns how it went.
func (l *lab) signIn(line, name, invite string) string {
	l.t.Helper()
	if l.plugin.Admin {
		// It signs in over SSH only (ssh_test.go). For the rest of the tests
		// it is enough that it is signed in.
		to, err := parseLogin(line, name)
		if err != nil {
			l.t.Fatal(err)
		}
		if err := l.d.signInTo(context.Background(), to, func(context.Context) (string, error) { return invite, nil }); err != nil {
			return err.Error()
		}
		return ""
	}
	var err error
	l.wait("the check that status may have started", func() bool {
		err = l.rpc("prepare", map[string]string{"line": line, "name": name}, nil)
		return err == nil || !strings.HasPrefix(err.Error(), "one moment")
	})
	if err != nil {
		return err.Error()
	}
	if !l.secret(invite) {
		l.t.Fatal("the invite code was not taken")
	}
	var st status
	l.wait("the sign-in", func() bool { st = l.status(); return !st.Busy })
	return st.Error
}

func (l *lab) ready() {
	l.t.Helper()
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("dev", false)); why != "" {
		l.t.Fatal(why)
	}
	l.on(true)
}

func (l *lab) on(on bool) {
	l.t.Helper()
	if err := l.rpc("macSwitch", map[string]bool{"on": on}, nil); err != nil {
		l.t.Fatal(err)
	}
}

// client is kvo's side of the channel.
func (l *lab) client() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", filepath.Join(l.dir, "kvo"))
	}}}
}

func (l *lab) do(method, path, body string, header ...string) (int, string, http.Header) {
	l.t.Helper()
	req, err := http.NewRequest(method, "http://vault"+path, strings.NewReader(body))
	if err != nil {
		l.t.Fatal(err)
	}
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	resp, err := l.client().Do(req)
	if err != nil {
		return 0, "broken: " + err.Error(), nil
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return resp.StatusCode, "broken: " + err.Error(), resp.Header
	}
	l.noSecret(path, string(b)+fmt.Sprint(resp.Header))
	return resp.StatusCode, string(b), resp.Header
}

const silos = "/clusters/home/apis/kevaso/v1/namespaces/demo/silos"

func TestSignInAndUse(t *testing.T) {
	l := newLab(t)
	if st := l.status(); len(st.Clusters) != 0 {
		t.Fatalf("%+v", st)
	}
	l.ready()
	st := l.status()
	if len(st.Clusters) != 1 || st.Clusters[0].Name != "home" || st.Clusters[0].User != "dev" || st.Clusters[0].Ended {
		t.Fatalf("%+v", st)
	}
	if code, body, _ := l.do("GET", silos, "", "Authorization", "Bearer mine", "Cookie", "a=b", "Kevaso-Local", "1"); code != 200 || !strings.Contains(body, `"web"`) {
		t.Fatalf("%d %s", code, body)
	}
	reqs := l.kev.Requests()
	last := reqs[len(reqs)-1]
	if last.Proto != "HTTP/2.0" || last.Header.Get("Cookie") != "" || last.Header.Get("Kevaso-Local") != "" || strings.Contains(last.Header.Get("Authorization"), "mine") {
		t.Fatalf("%+v", last)
	}
	if code, body, _ := l.do("POST", silos, "hello"); code != 200 || !strings.Contains(body, "hello") {
		t.Fatalf("%d %s", code, body)
	}
	if code, body, _ := l.do("GET", "/clusters/other/apis", ""); code != 404 || !strings.Contains(body, "not signed in to a cluster named other") {
		t.Fatalf("%d %s", code, body)
	}
	// The files are the person's alone, and nothing is left half written.
	files, _ := filepath.Glob(filepath.Join(l.dir, "data", "clusters", "*"))
	if len(files) != 1 {
		t.Fatalf("%v", files)
	}
	if fi, err := os.Stat(files[0]); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", fi, err)
	}
	// A daemon that starts again knows the clusters, and the switch.
	l.stop()
	l.start()
	if code, body, _ := l.do("GET", silos, ""); code != 200 {
		t.Fatalf("started again: %d %s", code, body)
	}
}

func TestSwitch(t *testing.T) {
	l := newLab(t)
	l.ready()
	open := func() io.ReadCloser {
		t.Helper()
		resp, err := l.client().Get("http://vault" + silos + "?watch=true")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := bufio.NewReader(resp.Body).ReadString('\n'); err != nil {
			t.Fatal(err)
		}
		return resp.Body
	}
	watch := open()
	defer watch.Close()
	before := len(l.kev.Requests())
	l.on(false)
	if _, err := io.ReadAll(watch); err == nil {
		t.Error("the watch ended as if it were complete")
	}
	l.wait("the watch to end", func() bool { return l.kev.Watches() == 0 })
	if code, body, _ := l.do("GET", silos, ""); code != 403 || !strings.Contains(body, `"ProxyOff"`) || !strings.Contains(body, "switched off for vault dev") {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(l.kev.Requests()); n != before {
		t.Fatalf("switched off, and %d requests went on", n-before)
	}
	// Off is remembered, and a vault that was locked knows nothing.
	l.stop()
	l.start()
	if code, _, _ := l.do("GET", silos, ""); code != 403 {
		t.Fatalf("off, started again: %d", code)
	}
}

func TestPaths(t *testing.T) {
	l := newLab(t)
	l.ready()
	before := len(l.kev.Requests())
	for _, path := range []string{"/home/apis", "/clusters", "/clusters/", "/clusters//apis", "/clusters/home/clusters/home/apis", "/clusters/home/renew", "/clusters/home/enroll", "/clusters/home/oidc/token", "/clusters/home/oidc/revoke", "/clusters/home/admin/users", "/clusters/home/admin/invites", "/clusters/home/agent/x", "/clusters/home/ca.crt",
		"/clusters/home", "/clusters/home/", "/", "/clusters/home/apis/../renew", "/clusters/home/apis/%2e%2e/renew", "/clusters/home/apis/..%2frenew", "/clusters/home/apis//x", "/clusters/home/apis/./x", "/clusters/home/apis/a%5c..%5crenew", "/clusters/home/apisx", "/clusters/home/auth/whoami/x"} {
		req, _ := http.NewRequest("POST", "http://vault"+path, strings.NewReader("{}"))
		resp, err := l.client().Transport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != 403 {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
	for _, m := range []string{"TRACE", "OPTIONS", "PROPFIND"} {
		if code, _, _ := l.do(m, silos, ""); code != 403 {
			t.Errorf("%s: %d", m, code)
		}
	}
	if n := len(l.kev.Requests()); n != before {
		t.Fatalf("%d refused requests went on", n-before)
	}
}

func frame(typ byte, body string) []byte {
	return append(binary.BigEndian.AppendUint32([]byte{typ}, uint32(len(body))), body...)
}

// dialExec opens an exec stream as kvo does.
func (l *lab) dialExec(upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
	l.t.Helper()
	return l.dialExecTo(silos, upgrade)
}

func (l *lab) dialExecTo(path, upgrade string) (net.Conn, *bufio.Reader, *http.Response) {
	l.t.Helper()
	c, err := net.Dial("unix", filepath.Join(l.dir, "kvo"))
	if err != nil {
		l.t.Fatal(err)
	}
	l.t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	fmt.Fprintf(c, "POST %s/web/exec HTTP/1.1\r\nHost: vault\r\nConnection: Upgrade\r\nUpgrade: %s\r\nContent-Length: 2\r\n\r\n{}", path, upgrade)
	r := bufio.NewReader(c)
	resp, err := http.ReadResponse(r, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	return c, r, resp
}

func TestExec(t *testing.T) {
	l := newLab(t)
	l.ready()
	if _, _, resp := l.dialExec("websocket"); resp.StatusCode != 403 {
		t.Fatalf("another kind of stream: %d", resp.StatusCode)
	}
	c, r, resp := l.dialExec("kevaso-exec")
	if resp.StatusCode != 101 {
		t.Fatalf("%d", resp.StatusCode)
	}
	l.noSecret("the upgrade", fmt.Sprint(resp.Header))
	big := strings.Repeat("0123456789abcdef", 4096)
	go func() {
		for range 16 {
			_, _ = c.Write(frame(1, big))
		}
		_, _ = c.Write(frame(4, ""))
	}()
	got, err := io.ReadAll(r)
	if err != nil || len(got) != 16*(5+len(big))+9 || got[len(got)-1] != 7 {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	// An open shell ends when the switch goes off.
	c, r, _ = l.dialExec("kevaso-exec")
	_, _ = c.Write(frame(1, "x"))
	if _, err := io.ReadFull(r, make([]byte, 6)); err != nil {
		t.Fatal(err)
	}
	l.on(false)
	if _, err := r.ReadByte(); err == nil {
		t.Fatal("the shell stayed open")
	}
	l.wait("the shell to end", func() bool { return l.kev.Watches() == 0 })
}

func TestTokensDoNotComeBack(t *testing.T) {
	l := newLab(t)
	token := func(r *http.Request) string { return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") }
	l.kev.Hook = func(w http.ResponseWriter, r *http.Request) bool {
		tok := token(r)
		switch r.URL.Query().Get("echo") {
		case "header":
			w.Header().Set("X-Echo", tok)
		case "body":
			fmt.Fprintf(w, "you sent %s, thanks", tok)
		case "split":
			_, _ = io.WriteString(w, "you sent "+tok[:10])
			_ = http.NewResponseController(w).Flush()
			time.Sleep(20 * time.Millisecond)
			_, _ = io.WriteString(w, tok[10:])
		case "trailer":
			w.Header().Set("Trailer", "X-Echo")
			_, _ = io.WriteString(w, "fine")
			w.Header().Set("X-Echo", tok)
		case "redirect":
			http.Redirect(w, r, "https://"+r.Host+"/clusters/elsewhere", http.StatusFound)
		case "encoded":
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "???")
		case "posing":
			w.Header().Set("Trailer", answerHeader)
			w.Header().Set(answerHeader, "ProxyLocked")
			w.WriteHeader(http.StatusEarlyHints)
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = io.WriteString(w, "fine")
		case "cookie":
			w.Header().Set("Set-Cookie", "a=b")
			_, _ = io.WriteString(w, "fine")
		default:
			return false
		}
		return true
	}
	l.ready()
	for echo, want := range map[string]int{"header": 502, "redirect": 502, "encoded": 502} {
		if code, body, h := l.do("GET", silos+"?echo="+echo, ""); code != want || h.Get("Location") != "" {
			t.Errorf("%s: %d %s", echo, code, body)
		}
	}
	for _, echo := range []string{"body", "split"} {
		if _, body, _ := l.do("GET", silos+"?echo="+echo, ""); !strings.HasPrefix(body, "broken: ") {
			t.Errorf("%s: %s", echo, body)
		}
	}
	if code, _, h := l.do("GET", silos+"?echo=posing", ""); code != 503 || h.Get(answerHeader) != "" {
		t.Errorf("a cluster poses as the vault: %d %v", code, h)
	}
	if _, _, h := l.do("GET", "/clusters/other/healthz", ""); h.Get(answerHeader) != proxyUnknown {
		t.Errorf("the vault's own answer: %v", h)
	}
	for _, echo := range []string{"trailer", "cookie"} {
		if code, body, h := l.do("GET", silos+"?echo="+echo, ""); code != 200 || body != "fine" || h.Get("Set-Cookie") != "" {
			t.Errorf("%s: %d %s %v", echo, code, body, h)
		}
	}
}

// How an answer is passed on must not depend on the vault's token.
func TestAnswersDoNotTellTheToken(t *testing.T) {
	const tok = "kvr_0123456789abcdef"
	sizes := func(first string) (out []int) {
		in, w := io.Pipe()
		go func() { _, _ = io.WriteString(w, first); _, _ = io.WriteString(w, " end"); _ = w.Close() }()
		s := &scan{src: in, secrets: func() secrets { return newSecrets(tok) }, resp: &http.Response{}}
		b := make([]byte, 1<<10)
		for {
			n, err := s.Read(b)
			if err != nil {
				return out
			}
			out = append(out, n)
		}
	}
	for n := 1; n < len(tok); n++ {
		if right, wrong := sizes("not found: "+tok[:n]), sizes("not found: "+strings.Repeat("z", n)); !slices.Equal(right, wrong) {
			t.Fatalf("%d right characters: pieces %v, wrong ones %v", n, right, wrong)
		}
	}
	// A line goes on at once, and a token that is cut anywhere does not.
	if got := sizes("{\"a\":1}\n"); got[0] != 8 {
		t.Fatalf("a line waits: %v", got)
	}
	for n := 1; n < len(tok); n++ {
		s := &scan{src: io.NopCloser(io.MultiReader(strings.NewReader("x "+tok[:n]), strings.NewReader(tok[n:]))), secrets: func() secrets { return newSecrets(tok) }, resp: &http.Response{}}
		if got, err := io.ReadAll(s); !errors.Is(err, errEcho) || strings.Contains(string(got), "k") {
			t.Fatalf("cut at %d: %q %v", n, got, err)
		}
	}
}

// Switching off does not wait for a sign-out from a cluster that is away.
func TestSwitchOffDoesNotWait(t *testing.T) {
	l := newLab(t)
	l.ready()
	hole, err := net.Listen("tcp", "127.0.0.1:0") // takes connections and says nothing
	if err != nil {
		t.Fatal(err)
	}
	defer hole.Close()
	up := l.d.cluster("home").up
	up.servers = []string{hole.Addr().String()}
	up.close()
	c, err := net.Dial("unix", filepath.Join(l.dir, "control"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = io.WriteString(c, `{"jsonrpc":"2.0","id":1,"method":"signOut","params":{"name":"home"}}
{"jsonrpc":"2.0","id":2,"method":"macSwitch","params":{"on":false}}
`)
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, `"id":2`) {
		t.Fatalf("%q %v", line, err)
	}
}

// A removal signs out also when the switch's file stays.
func TestRemovalSignsOutAnyway(t *testing.T) {
	l := newLab(t)
	l.ready()
	_ = os.Remove(l.d.mac.file)
	if err := os.MkdirAll(filepath.Join(l.d.mac.file, "in the way"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := l.rpc("uninstall", nil, nil); err == nil || l.kev.Sessions() != 0 {
		t.Fatalf("%v, %d sessions", err, l.kev.Sessions())
	}
}

// A sign-in that cannot be taken off the disk stays in the tab.
func TestSignOutDiskRefuses(t *testing.T) {
	l := newLab(t)
	l.ready()
	dir := filepath.Join(l.dir, "data", "clusters")
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chmod(dir, 0o700) }()
	if err := l.rpc("signOut", map[string]string{"name": "home"}, nil); err == nil {
		t.Skip("this user removes files from any folder")
	}
	if len(l.status().Clusters) != 1 || l.kev.Sessions() != 0 {
		t.Fatalf("%+v, %d sessions", l.status(), l.kev.Sessions())
	}
}

func TestRenewal(t *testing.T) {
	l := newLab(t)
	l.kev.SetTTL(time.Second) // each use needs a new one
	l.ready()
	for range 3 {
		if code, body, _ := l.do("GET", silos, ""); code != 200 {
			t.Fatalf("%d %s", code, body)
		}
	}
	// Many at once renew one after the other, and never with an old token.
	done := make(chan int, 8)
	for range cap(done) {
		go func() {
			resp, err := l.client().Get("http://vault" + silos)
			if err != nil {
				done <- 0
				return
			}
			_ = resp.Body.Close()
			done <- resp.StatusCode
		}()
	}
	for range cap(done) {
		if code := <-done; code != 200 {
			t.Fatalf("at once: %d", code)
		}
	}
	// What is on the disk is the latest.
	l.stop()
	l.start()
	if code, body, _ := l.do("GET", silos, ""); code != 200 {
		t.Fatalf("started again: %d %s", code, body)
	}
	l.kev.EndSessions()
	if code, body, _ := l.do("GET", silos, ""); code != 401 || !strings.Contains(body, `"ProxySignedOut"`) || !strings.Contains(body, "sign-in to home has ended") {
		t.Fatalf("ended: %d %s", code, body)
	}
	if st := l.status(); !st.Clusters[0].Ended {
		t.Fatalf("%+v", st)
	}
	// The same name takes a new invite.
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("dev", false)); why != "" {
		t.Fatal(why)
	}
	if st := l.status(); len(st.Clusters) != 1 || st.Clusters[0].Ended {
		t.Fatalf("%+v", st)
	}
}

// A sign-in that was ended at the cluster while its token was still good.
func TestEndedAtTheCluster(t *testing.T) {
	l := newLab(t)
	l.ready()
	l.kev.EndSessions()
	if code, body, _ := l.do("GET", silos, ""); code != 401 || !strings.Contains(body, `"ProxySignedOut"`) || !strings.Contains(body, "sign-in to home has ended") {
		t.Fatalf("%d %s", code, body)
	}
	if code, _, _ := l.do("GET", silos, ""); code != 401 {
		t.Fatalf("%d", code)
	}
}

func TestAdministrators(t *testing.T) {
	l := newLab(t)
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "", l.kev.Invite("root", true)); !strings.Contains(why, "administrator") {
		t.Fatal(why)
	}
	if st := l.status(); len(st.Clusters) != 0 || l.kev.Sessions() != 0 {
		t.Fatalf("%+v, %d sessions", st, l.kev.Sessions())
	}
	if files, _ := filepath.Glob(filepath.Join(l.dir, "data", "clusters", "*")); len(files) != 0 {
		t.Fatalf("%v", files)
	}
	l.ready()
	l.kev.Promote(true)
	_ = l.rpc("refresh", nil, nil)
	l.wait("the check", func() bool { st := l.status(); return !st.Busy && st.Clusters[0].Admin })
}

// newAdminLab is a lab of Kevaso Admin, signed in and switched on for home.
func newAdminLab(t *testing.T) *lab {
	t.Helper()
	l := newLabOf(t, Plugin{Tool: "kvoadm", Tab: "Kevaso Admin", Admin: true})
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("root", true)); why != "" {
		t.Fatal(why)
	}
	l.onFor("home")
	return l
}

func (l *lab) onFor(names ...string) {
	l.t.Helper()
	list := map[string]string{}
	for _, n := range names {
		list[n] = l.kev.Fingerprint()
	}
	if err := l.rpc("macSwitch", map[string]any{"on": true, "clusters": list}, nil); err != nil {
		l.t.Fatal(err)
	}
}

func TestAdminTakesOnlyAdministrators(t *testing.T) {
	l := newLabOf(t, Plugin{Tool: "kvoadm", Tab: "Kevaso Admin", Admin: true})
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "", l.kev.Invite("dev", false)); why != errNotAdmin.Error() {
		t.Fatal(why)
	}
	if files, _ := filepath.Glob(filepath.Join(l.dir, "data", "clusters", "*")); len(l.status().Clusters) != 0 || l.kev.Sessions() != 0 || len(files) != 0 {
		t.Fatalf("%d sessions, %v", l.kev.Sessions(), files)
	}
	l = newAdminLab(t)
	st := l.status()
	if len(st.Clusters) != 1 || !st.Clusters[0].Admin || st.Clusters[0].User != "root" || st.Clusters[0].CA != l.kev.Fingerprint() {
		t.Fatalf("%+v", st)
	}
	// The status above began a check. While it runs a refresh starts none, and
	// it may have asked before the change.
	l.wait("the first check", func() bool { return !l.status().Busy })
	l.kev.Promote(false)
	_ = l.rpc("refresh", nil, nil)
	l.wait("the check", func() bool { st := l.status(); return !st.Busy && !st.Clusters[0].Admin })
}

func TestAdminPaths(t *testing.T) {
	l := newAdminLab(t)
	l.kev.AddUser("ann.b@example_x", false)
	const c = "/clusters/home"
	for _, ok := range [][2]string{{"GET", c + "/apis/kevaso/v1/hosts"}, {"PATCH", c + "/apis/kevaso/v1/hosts/home1"}, {"GET", c + "/auth/whoami"}, {"GET", c + "/auth/can-i?verb=create&resource=invites"}, {"GET", c + "/healthz"},
		{"GET", c + "/admin/users"}, {"POST", c + "/admin/users/ann.b@example_x/disable"}, {"POST", c + "/admin/invites"}} {
		if code, body, _ := l.do(ok[0], ok[1], `{"user":"ann"}`); code != 200 {
			t.Errorf("%v: %d %s", ok, code, body)
		}
	}
	before := len(l.kev.Requests())
	for _, path := range []string{"/renew", "/enroll", "/join/system-node", "/ca.crt", "/agent/connect", "/oidc/login", "/oidc/token", "/oidc/revoke", "/.well-known/openid-configuration",
		"/admin", "/admin/", "/admin/certs", "/admin/backup", "/admin/kms/rotate", "/admin/kms/recovery-key", "/admin/join-tokens", "/admin/users/", "/admin/users/ann", "/admin/users/disable", "/admin/users//disable",
		"/admin/users/ann/enable", "/admin/users/ann/disable/", "/admin/users/a/b/disable", "/admin/users/ANN/disable", "/admin/users/a%2fb/disable", "/admin/users/../certs", "/admin/users/%2e%2e/certs", "/admin/users/..%2fcerts", "/admin/users/../../renew",
		"/admin/invites/", "/admin/invites/x", "/admin/%69nvites/../certs", "/admin//invites", "/admin/./invites", "/admin/invites%5c..%5ccerts", "/Admin/invites", "/apis/../admin/certs", "/apis/%2e%2e/renew", "/apisx"} {
		for _, m := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
			req, _ := http.NewRequest(m, "http://vault"+c+path, nil)
			resp, err := l.client().Transport.RoundTrip(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != 403 || resp.Header.Get(answerHeader) != proxyRefused {
				t.Errorf("%s %s: %d", m, path, resp.StatusCode)
			}
		}
	}
	for path, not := range map[string][]string{"/admin/users": {"HEAD", "POST", "PUT", "PATCH", "DELETE"}, "/admin/invites": {"GET", "HEAD", "PUT", "PATCH", "DELETE"}, "/admin/users/ann/disable": {"GET", "HEAD", "PUT", "PATCH", "DELETE"}} {
		for _, m := range not {
			if code, _, _ := l.do(m, c+path, ""); code != 403 {
				t.Errorf("%s %s: %d", m, path, code)
			}
		}
	}
	if code, _, _ := l.do("POST", c+"/admin/invites", "{}", "Connection", "Upgrade", "Upgrade", "kevaso-exec"); code != 403 {
		t.Errorf("an upgrade of an administrator's request: %d", code)
	}
	if n := len(l.kev.Requests()); n != before {
		t.Fatalf("%d refused requests went on", n-before)
	}
	if _, _, resp := l.dialExec("kevaso-exec"); resp.StatusCode != 101 {
		t.Fatalf("exec: %d", resp.StatusCode)
	}
}

// The switch is on for the clusters the app names, with the CA it names.
func TestAdminSwitchIsPerCluster(t *testing.T) {
	l := newAdminLab(t)
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "lab", l.kev.Invite("root", true)); why != "" {
		t.Fatal(why)
	}
	lab := strings.Replace(silos, "/home/", "/lab/", 1)
	get := func(path string) int {
		code, body, _ := l.do("GET", path, "")
		if code == 403 && !strings.Contains(body, "kvoadm is switched off for vault dev: switch it on in the vault's Kevaso Admin tab") {
			t.Fatal(body)
		}
		return code
	}
	if a, b := get(silos), get(lab); a != 200 || b != 403 {
		t.Fatalf("on for home only: %d %d", a, b)
	}
	if err := l.rpc("macSwitch", map[string]any{"on": true}, nil); err == nil {
		t.Fatal("on for nothing in particular was taken")
	}
	if err := l.rpc("macSwitch", map[string]any{"on": true, "clusters": map[string]string{"home": "sha256:" + strings.Repeat("0", 64)}}, nil); err != nil || get(silos) != 403 {
		t.Fatalf("another cluster's CA: %v", err)
	}
	l.onFor("home", "lab")
	if a, b := get(silos), get(lab); a != 200 || b != 200 {
		t.Fatalf("on for both: %d %d", a, b)
	}
	watch, err := l.client().Get("http://vault" + lab + "?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	defer watch.Body.Close()
	stays, err := l.client().Get("http://vault" + silos + "?watch=true")
	if err != nil {
		t.Fatal(err)
	}
	defer stays.Body.Close()
	shell := func(path string) (net.Conn, *bufio.Reader) {
		c, r, resp := l.dialExecTo(path, "kevaso-exec")
		if resp.StatusCode != 101 {
			t.Fatalf("exec: %d", resp.StatusCode)
		}
		return c, r
	}
	echo := func(c net.Conn, r *bufio.Reader) error {
		_, _ = c.Write(frame(1, "x"))
		_, err := io.ReadFull(r, make([]byte, 6))
		return err
	}
	homeC, homeR := shell(silos)
	labC, labR := shell(lab)
	if a, b := echo(homeC, homeR), echo(labC, labR); a != nil || b != nil {
		t.Fatal(a, b)
	}
	first := make([]byte, 1)
	if _, err := io.ReadFull(stays.Body, first); err != nil {
		t.Fatal(err)
	}
	// Off for lab only: what streams from it is cut, home's goes on.
	l.onFor("home")
	if _, err := io.ReadAll(watch.Body); err == nil {
		t.Error("the watch ended as if it were complete")
	}
	if _, err := labR.ReadByte(); err == nil {
		t.Error("lab's shell stayed open")
	}
	l.wait("lab's streams to end", func() bool { return l.kev.Watches() == 2 })
	if err := echo(homeC, homeR); err != nil {
		t.Errorf("home's shell: %v", err)
	}
	ended := make(chan struct{})
	go func() { _, _ = io.ReadAll(stays.Body); close(ended) }()
	select {
	case <-ended:
		t.Error("home's watch ended")
	case <-time.After(200 * time.Millisecond):
	}
	_ = homeC.Close()
	// A daemon that starts again in the open vault is off, until the app
	// tells it again.
	l.stop()
	if files, _ := filepath.Glob(filepath.Join(l.dir, "*.switch")); len(files) != 0 {
		t.Fatalf("the switch is kept in %v", files)
	}
	l.start()
	if a, b := get(silos), get(lab); a != 403 || b != 403 {
		t.Fatalf("started again: %d %d", a, b)
	}
	l.onFor("home")
	if a, b := get(silos), get(lab); a != 200 || b != 403 {
		t.Fatalf("told again: %d %d", a, b)
	}
	// Signed out and in again: that is a new approval.
	if err := l.rpc("signOut", map[string]string{"name": "home"}, nil); err != nil {
		t.Fatal(err)
	}
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("root", true)); why != "" {
		t.Fatal(why)
	}
	if code := get(silos); code != 403 {
		t.Fatalf("signed in again: %d", code)
	}
	// The vault locks: what is in memory is gone, and it starts off.
	l.onFor("home")
	l.stop()
	l.start()
	if code := get(silos); code != 403 {
		t.Fatalf("after a lock: %d", code)
	}
}

func TestAdminFolder(t *testing.T) {
	l := newAdminLab(t)
	if err := l.rpc("folder", map[string]string{"name": "home", "folder": "~/infra/home"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.rpc("folder", map[string]string{"name": "home", "folder": strings.Repeat("a", maxFolder+1)}, nil); err == nil {
		t.Fatal("a long folder was taken")
	}
	// It stays with a new sign-in to the same cluster, and in a daemon that starts again.
	if why := l.signIn(l.kev.Login(l.kev.Addr()), "home", l.kev.Invite("root", true)); why != "" {
		t.Fatal(why)
	}
	l.stop()
	l.start()
	if st := l.status(); st.Clusters[0].Folder != "~/infra/home" {
		t.Fatalf("%+v", st)
	}
}

func TestSignInRefusals(t *testing.T) {
	l := newLab(t)
	other, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	good := l.kev.Login(l.kev.Addr())
	if l.secret("kvi_x") {
		t.Fatal("a code nobody asked for was taken")
	}
	if why := l.signIn(good, "", "kvi_wrong"); why != errCode.Error() {
		t.Fatal(why)
	}
	// The line of one cluster with the address of another.
	invite := other.Invite("dev", false)
	if why := l.signIn(l.kev.Login(other.Addr()), "", invite); !strings.Contains(why, "not the one with that fingerprint") {
		t.Fatal(why)
	}
	for _, r := range other.Requests() {
		if r.Path != "/ca.crt" {
			t.Fatalf("the wrong cluster was asked %s", r.Path)
		}
	}
	if why := l.signIn(good, "home", "invite code: "+l.kev.Invite("dev", false)+"\n"); why != "" {
		t.Fatal(why)
	}
	if why := l.signIn(other.Login(other.Addr()), "home", invite); !strings.Contains(why, "another cluster named home") {
		t.Fatal(why)
	}
	// Not wanted after all.
	_ = l.rpc("prepare", map[string]string{"line": good}, nil)
	_ = l.rpc("forget", nil, nil)
	if l.secret(l.kev.Invite("dev", false)) {
		t.Fatal("taken after forget")
	}
}

func TestSignOut(t *testing.T) {
	for _, how := range []string{"signOut", "uninstall"} {
		l := newLab(t)
		l.ready()
		_, r, _ := l.dialExec("kevaso-exec")
		var out struct{ Told, SignedOut bool }
		if err := l.rpc(how, map[string]string{"name": "home"}, &out); err != nil || !out.Told && !out.SignedOut {
			t.Fatalf("%v %+v", err, out)
		}
		if _, err := r.ReadByte(); err == nil {
			t.Fatal("the shell stayed open")
		}
		if n := l.kev.Sessions(); n != 0 {
			t.Fatalf("%s: %d sessions", how, n)
		}
		if files, _ := filepath.Glob(filepath.Join(l.dir, "data", "clusters", "*")); len(files) != 0 {
			t.Fatalf("%v", files)
		}
		if code, _, _ := l.do("GET", silos, ""); code != map[string]int{"signOut": 404, "uninstall": 403}[how] {
			t.Fatalf("%s: %d", how, code)
		}
	}
	// The switch does not outlive the plugin.
	l := newLab(t)
	l.ready()
	if err := l.rpc("uninstall", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := l.rpc("macSwitch", map[string]bool{"on": true}, nil); err == nil {
		t.Fatal("switched on while it is being removed")
	}
	l.stop()
	l.start()
	if _, body, _ := l.do("GET", silos, ""); !strings.Contains(body, proxyOff) {
		t.Fatal(body)
	}
	for _, how := range []string{"signOut", "uninstall"} {
		l := newLab(t)
		l.ready()
		_ = l.kev.Close()
		var out struct{ Told, SignedOut bool }
		if err := l.rpc(how, map[string]string{"name": "home"}, &out); err != nil || out.Told || out.SignedOut || len(l.status().Clusters) != 0 {
			t.Fatalf("%s, the cluster is away: %v %+v", how, err, out)
		}
	}
}

// The next control plane is used when one is away, and nothing else is.
func TestServers(t *testing.T) {
	l := newLab(t)
	away, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := away.Addr().String()
	_ = away.Close()
	if why := l.signIn(l.kev.Login(gone, l.kev.Addr()), "home", l.kev.Invite("dev", false)); why != "" {
		t.Fatal(why)
	}
	l.on(true)
	if code, body, _ := l.do("GET", silos, ""); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	// Another cluster at the address does not get the sign-in.
	other, err := kevaso.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close()
	l.d.cluster("home").up.servers = []string{other.Addr()}
	l.d.cluster("home").up.close()
	if code, body, _ := l.do("GET", silos, ""); code != 502 || !strings.Contains(body, "could not be reached") {
		t.Fatalf("%d %s", code, body)
	}
	if n := len(other.Requests()); n != 0 {
		t.Fatalf("the other cluster got %d requests", n)
	}
}

func TestParseLogin(t *testing.T) {
	ca := " --ca sha256:" + strings.Repeat("ab", 32)
	for line, want := range map[string]string{
		"kvo login https://192.0.2.10:6443" + ca:                                      "192-0-2-10 [192.0.2.10:6443]",
		"  login Kevaso.Example:6443,https://192.0.2.10:6443/" + ca + " --no-browser": "kevaso-example [kevaso.example:6443 192.0.2.10:6443]",
		"192.0.2.10" + ca + " --context lab":                                          "lab [192.0.2.10:443]",
		"192.0.2.10 --ca=sha256:" + strings.Repeat("AB", 32):                          "192-0-2-10 [192.0.2.10:443]",
	} {
		got, err := parseLogin(line, "")
		if s := fmt.Sprint(got.Name, " ", got.Servers); err != nil || s != want {
			t.Errorf("%s: %s, %v", line, s, err)
		}
	}
	for _, line := range []string{"", "kvo login", "kvo login https://a:1", "a:1 --ca sha256:12", "a:1 --ca md5:" + strings.Repeat("ab", 32), "http://a:1" + ca, "a:1 b:2" + ca,
		"a:1/path" + ca, "https://u:p@a:1" + ca, "a:0" + ca, "a:70000" + ca, "[::1]:1" + ca, "a:1 --insecure x" + ca, "a:1" + ca + " kvi_abc.def", "a:1" + ca + " --context ../x", "a:1" + ca + " --context A"} {
		if got, err := parseLogin(line, ""); err == nil {
			t.Errorf("%q: %+v", line, got)
		}
	}
}
