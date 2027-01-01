package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

const labCode = "eLabCode"

// toServer sends every request to one test server, whatever host it names.
type toServer struct{ u *url.URL }

func (s toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Test-Host", r.URL.Host)
	r.URL.Scheme, r.URL.Host = s.u.Scheme, s.u.Host
	return http.DefaultTransport.RoundTrip(r)
}

// cloudflare hands out access-1, then access-2 for refresh-1, and so on: each
// refresh token works once. Only the newest access token is good.
type cloudflare struct {
	mu     sync.Mutex
	seen   []*http.Request
	forms  []url.Values
	down   bool
	answer string // to a device code: an OAuth error, or "" for a token
	n      int
	life   int
	page   string
}

func (c *cloudflare) set(f func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	f()
}

func (c *cloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.seen = append(c.seen, r.Clone(context.Background()))
	if c.down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	send := func(code int, v any) {
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	reply := func(code int, result any) {
		send(code, map[string]any{"success": code == 200, "result": result, "errors": []any{}})
	}
	if r.Header.Get("X-Test-Host") == "dash.cloudflare.com" {
		_ = r.ParseForm()
		c.forms = append(c.forms, r.PostForm)
		switch f := r.PostForm; {
		case r.URL.Path == "/oauth2/device/auth":
			send(200, map[string]any{"device_code": "device-secret", "user_code": labCode, "verification_uri": c.page,
				"verification_uri_complete": c.page + "?user_code=" + labCode, "expires_in": 300, "interval": 1})
		case r.URL.Path == "/oauth2/revoke":
			send(200, nil)
		case f.Get("grant_type") == "refresh_token" && f.Get("refresh_token") != fmt.Sprint("refresh-", c.n):
			send(400, map[string]string{"error": "invalid_grant"})
		case f.Get("grant_type") != "refresh_token" && c.answer != "":
			send(400, map[string]string{"error": c.answer})
		default:
			c.n++
			send(200, map[string]any{"access_token": fmt.Sprint("access-", c.n), "refresh_token": fmt.Sprint("refresh-", c.n), "expires_in": c.life})
		}
		return
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	good := tok == fmt.Sprint("access-", c.n)
	switch {
	case r.URL.Path == "/client/v4/accounts" && good:
		reply(200, []map[string]string{{"id": "acc", "name": "Lab"}})
	case r.URL.Path == "/client/v4/user" && good:
		reply(200, map[string]string{"email": "lab@example.com"})
	case strings.HasPrefix(r.URL.Path, "/client/v4/echo"):
		reply(200, tok)
	default:
		reply(401, nil)
	}
}

// form is the nth form Cloudflare got (-1: the last), and how many it got.
func (c *cloudflare) form(n int) (url.Values, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if n < 0 {
		n += len(c.forms)
	}
	return c.forms[n], len(c.forms)
}

func (c *cloudflare) last() *http.Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen[len(c.seen)-1]
}

func lab(t *testing.T) (*daemon, *cloudflare) {
	t.Helper()
	cf := &cloudflare{answer: "authorization_pending", life: 3600, page: "https://dash.cloudflare.com/oauth2/device/verify"}
	srv := httptest.NewServer(cf)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	dir, err := os.MkdirTemp("/tmp", "cvcf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	env := map[string]string{"CV_VAULT": "prod", "CV_DATA_DIR": filepath.Join(dir, "data"), "CV_CONTROL_SOCKET": filepath.Join(dir, "c"),
		"CV_CHANNEL_API_SOCKET": filepath.Join(dir, "a")}
	d, err := newDaemon(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	d.upstream = toServer{u}
	return d, cf
}

// switchOn is the person switching wrangler in Terminal on: a new placeholder,
// then the app's word.
func switchOn(d *daemon) (string, error) {
	hold, err := d.newPlaceholder()
	if err != nil {
		return "", err
	}
	return hold, d.mac.set(true)
}

// signedIn waits for the sign-in under way to end.
func signedIn(t *testing.T, d *daemon) status {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if st := d.status(context.Background(), false); st.SignIn.Code == "" {
			return st
		}
	}
	t.Fatal("the sign-in did not end")
	return status{}
}

func signIn(t *testing.T, d *daemon, cf *cloudflare) {
	t.Helper()
	cf.set(func() { cf.answer = "" })
	d.startSignIn(context.Background())
	if st := signedIn(t, d); !st.SignedIn || st.SignIn.Error != "" {
		t.Fatalf("signed in: %+v", st)
	}
}

func TestSignIn(t *testing.T) {
	d, cf := lab(t)
	ctx := context.Background()
	d.startSignIn(ctx)
	d.startSignIn(ctx) // a second click keeps the code
	st := d.status(ctx, false)
	if st.SignedIn || st.SignIn.Code != labCode || st.SignIn.URL != cf.page+"?user_code="+labCode || st.SignIn.Every != 1 {
		t.Fatalf("waiting %+v", st)
	}
	f, n := cf.form(0)
	if n != 1 || f.Get("client_id") != clientID || !strings.Contains(f.Get("scope"), "workers_scripts:write") || !strings.HasSuffix(f.Get("scope"), " offline_access") {
		t.Fatalf("asked %v", f)
	}
	time.Sleep(1200 * time.Millisecond) // one poll, still pending
	cf.set(func() { cf.answer = "" })
	st = signedIn(t, d)
	if !st.SignedIn || st.Email != "lab@example.com" || len(st.Accounts) != 1 || st.Accounts[0] != "Lab" || st.Error != "" {
		t.Fatalf("signed in %+v", st)
	}
	if fi, err := os.Stat(d.loginFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("login file %v %v", fi, err)
	}
	// Cloudflare being away does not sign the vault out.
	cf.set(func() { cf.down = true })
	if st := d.status(ctx, true); !st.SignedIn || !strings.Contains(st.Error, "could not be reached") {
		t.Fatalf("offline %+v", st)
	}
	cf.set(func() { cf.down = false })
	if err := d.signOut(ctx); err != nil {
		t.Fatal(err)
	}
	if f, _ := cf.form(-1); f.Get("token") != "refresh-1" || cf.last().URL.Path != "/oauth2/revoke" {
		t.Fatalf("revoked %v", f)
	}
	if st := d.status(ctx, false); st.SignedIn || st.Error != "" {
		t.Fatalf("signed out %+v", st)
	}
}

func TestSignInThatFails(t *testing.T) {
	d, cf := lab(t)
	ctx := context.Background()
	for answer, want := range map[string]string{"access_denied": "refused on Cloudflare's page", "expired_token": "code expired", "invalid_client": "did not finish"} {
		cf.set(func() { cf.answer = answer })
		d.startSignIn(ctx)
		if st := signedIn(t, d); st.SignedIn || !strings.Contains(st.SignIn.Error, want) {
			t.Errorf("%s: %+v", answer, st)
		}
	}
	cf.set(func() { cf.answer = "" })
	d.startSignIn(ctx)
	d.cancelSignIn()
	time.Sleep(1200 * time.Millisecond)
	if st := d.status(ctx, false); st.SignedIn || st.SignIn != (signInState{}) {
		t.Errorf("cancelled: %+v", st)
	}
	for _, page := range []string{"https://dash.cloudflare.com.evil.example/x", "http://dash.cloudflare.com/x", "https://me@dash.cloudflare.com/x"} {
		cf.set(func() { cf.page = page })
		d.startSignIn(ctx)
		if st := d.status(ctx, false); st.SignIn.Code != "" || st.SignIn.Error == "" {
			t.Errorf("%s: %+v", page, st)
		}
	}
	cf.set(func() { cf.down = true })
	d.startSignIn(ctx)
	if st := d.status(ctx, false); !strings.Contains(st.SignIn.Error, "could not be reached") {
		t.Errorf("offline: %+v", st)
	}
}

func TestRenewal(t *testing.T) {
	d, cf := lab(t)
	ctx := context.Background()
	signIn(t, d, cf)
	soon := func() {
		t.Helper()
		l, err := d.readLogin()
		if err != nil {
			t.Fatal(err)
		}
		l.Expires = time.Now().Add(time.Minute)
		if err := d.saveLogin(*l); err != nil {
			t.Fatal(err)
		}
	}
	soon()
	// Many calls at once renew once; a caller that left does not stop it.
	gone, leave := context.WithCancel(ctx)
	leave()
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if tok, err := d.accessToken(gone, ""); tok != "access-2" || err != nil {
				t.Errorf("renewed: %v", err)
			}
		})
	}
	wg.Wait()
	if l, _ := d.readLogin(); l.Refresh != "refresh-2" {
		t.Fatal("the new refresh token was not kept")
	}
	// Offline keeps the sign-in.
	soon()
	cf.set(func() { cf.down = true })
	if _, err := d.accessToken(ctx, ""); !errors.Is(err, errUnreachable) {
		t.Fatal(err)
	}
	cf.set(func() { cf.down = false })
	if tok, err := d.accessToken(ctx, ""); tok != "access-3" || err != nil {
		t.Fatal(err)
	}
	// A token Cloudflare refuses early is renewed by the check.
	cf.set(func() { cf.n = 4 })
	l, _ := d.readLogin()
	l.Refresh = "refresh-4"
	_ = d.saveLogin(*l)
	if st := d.status(ctx, true); !st.SignedIn || st.Error != "" || len(st.Accounts) != 1 {
		t.Fatalf("refused token: %+v", st)
	}
	// A sign-in ended at Cloudflare asks for a new one.
	cf.set(func() { cf.n = 9 })
	if st := d.status(ctx, true); st.SignedIn || !strings.Contains(st.SignIn.Error, "Sign in again") {
		t.Fatalf("ended: %+v", st)
	}
	if _, err := os.Stat(d.loginFile()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
}

func TestProxy(t *testing.T) {
	d, cf := lab(t)
	srv := httptest.NewServer(d.apiHandler())
	defer srv.Close()
	hold, err := switchOn(d)
	if err != nil {
		t.Fatal(err)
	}
	call := func(path, auth string, change func(*http.Request)) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, srv.URL+path, strings.NewReader("body"))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		req.Header.Set("Cookie", "mine=1")
		req.Header.Set("X-Auth-Key", "mine")
		if change != nil {
			change(req)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.Header.Get("Set-Cookie") != "" {
			t.Error("a cookie came back")
		}
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := call("/client/v4/echo", "Bearer "+hold, nil); code != 401 || !strings.Contains(body, "not signed in to Cloudflare in vault prod") {
		t.Fatalf("signed out: %d %s", code, body)
	}
	signIn(t, d, cf)
	if code, body := call("/client/v4/user/tokens/verify", "Bearer "+hold, nil); code != 200 || !strings.Contains(body, `"status":"active"`) || cf.last().URL.Path == "/client/v4/user/tokens/verify" {
		t.Fatalf("verify: %d %s", code, body)
	}
	if code, body := call("/client/v4/user?a=1", "Bearer "+hold, nil); code != 200 || !strings.Contains(body, "lab@example.com") {
		t.Fatalf("placeholder: %d %s", code, body)
	}
	got := cf.last()
	if got.Header.Get("Authorization") != "Bearer access-1" {
		t.Errorf("Cloudflare got %q, not the vault's token", got.Header.Get("Authorization"))
	}
	if got.Header.Get("X-Test-Host") != "api.cloudflare.com" || got.URL.RawQuery != "a=1" || got.Method != http.MethodPost {
		t.Errorf("sent %s %s to %s", got.Method, got.URL, got.Header.Get("X-Test-Host"))
	}
	for _, h := range []string{"Cookie", "X-Auth-Key", "X-Forwarded-For"} {
		if got.Header.Get(h) != "" {
			t.Errorf("%s was sent on", h)
		}
	}
	// An upload's own token stays, and the vault's is not added.
	if code, body := call("/client/v4/echo", "Bearer upload-token", nil); code != 200 || !strings.Contains(body, "upload-token") || strings.Contains(body, "access-1") {
		t.Fatalf("upload token: %d %s", code, body)
	}
	if err := d.mac.set(false); err != nil {
		t.Fatal(err)
	}
	if code, body := call("/client/v4/echo", "Bearer upload-token", nil); code != 200 || !strings.Contains(body, "upload-token") {
		t.Fatalf("upload token, switched off: %d %s", code, body)
	}
	if err := d.mac.set(true); err != nil {
		t.Fatal(err)
	}
	sent := len(cf.seen)
	for name, c := range map[string]struct {
		path, auth string
		change     func(*http.Request)
		code       int
	}{
		"no token":            {"/client/v4/echo", "", nil, 401},
		"basic":               {"/client/v4/echo", "Basic " + hold, nil, 401},
		"an old placeholder":  {"/client/v4/echo", "Bearer cv-vault-" + strings.Repeat("0", 64), nil, 401},
		"not the API":         {"/other", "Bearer " + hold, nil, 404},
		"out of the API":      {"/client/v4/%2e%2e/%2e%2e/x", "Bearer " + hold, nil, 404},
		"another name for it": {"/client/v4/echo", "Bearer " + hold, func(r *http.Request) { r.Host = "evil.example:80" }, 403},
	} {
		if code, body := call(c.path, c.auth, c.change); code != c.code || !strings.Contains(body, `"errors":[{`) {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
	if len(cf.seen) != sent {
		t.Error("a refused request reached Cloudflare")
	}
}

// proxyTo signs the lab's daemon in and puts cloudflare behind its proxy
// in place of the lab's Cloudflare.
func proxyTo(t *testing.T, cloudflare http.HandlerFunc) (d *daemon, proxy, hold string) {
	t.Helper()
	d, cf := lab(t)
	signIn(t, d, cf)
	up := httptest.NewServer(cloudflare)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	d.upstream = toServer{u}
	srv := httptest.NewServer(d.apiHandler())
	t.Cleanup(srv.Close)
	hold, err := switchOn(d)
	if err != nil {
		t.Fatal(err)
	}
	return d, srv.URL, hold
}

// The placeholder works only while the switch is on for this vault. A new
// switch-on and a sign-out end the earlier one for good; a lock, which starts
// a new daemon on the same disk, does not.
func TestPlaceholderFollowsTheSwitch(t *testing.T) {
	d, cf := lab(t)
	signIn(t, d, cf)
	ctx := context.Background()
	control := func(d *daemon, method, params string) string {
		t.Helper()
		out := d.handle(ctx, []byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
		if out.Error != nil {
			t.Fatalf("%s: %s", method, out.Error.Message)
		}
		if m, ok := out.Result.(map[string]string); ok {
			return m["token"]
		}
		return ""
	}
	expect := func(when string, d *daemon, hold string, code int, says string) {
		t.Helper()
		srv := httptest.NewServer(d.apiHandler())
		defer srv.Close()
		cf.mu.Lock()
		sent := len(cf.seen)
		cf.mu.Unlock()
		resp, body := send(t, "GET", srv.URL+"/client/v4/user", "Bearer "+hold)
		if resp.StatusCode != code || !strings.Contains(body, says) {
			t.Errorf("%s: %d %s", when, resp.StatusCode, body)
		}
		cf.mu.Lock()
		defer cf.mu.Unlock()
		if code != 200 && len(cf.seen) != sent {
			t.Errorf("%s: the request reached Cloudflare", when)
		}
	}
	const off, old = "switched off for vault prod", "this terminal has an old address"
	unlocked := func() *daemon {
		t.Helper()
		control := filepath.Join(t.TempDir(), "c") // a new machine: nothing is remembered
		next, err := newDaemon(func(k string) string {
			return map[string]string{"CV_VAULT": d.vault, "CV_DATA_DIR": d.dataDir, "CV_CONTROL_SOCKET": control}[k]
		})
		if err != nil {
			t.Fatal(err)
		}
		next.upstream = d.upstream
		next.mac.wait = 50 * time.Millisecond
		return next
	}

	first := control(d, "macSetup", `{}`)
	control(d, "macSwitch", `{"on":true}`)
	expect("on", d, first, 200, "lab@example.com")

	d = unlocked()
	expect("after an unlock, before the app says anything", d, first, 403, off)
	control(d, "macSwitch", `{"on":true}`)
	expect("after an unlock with the switch on", d, first, 200, "lab@example.com")

	control(d, "macSwitch", `{"on":false}`)
	expect("off", d, first, 403, off)
	d = unlocked()
	control(d, "macSwitch", `{"on":false}`)
	expect("off, after an unlock", d, first, 403, off)
	second := control(d, "macSetup", `{}`)
	control(d, "macSwitch", `{"on":true}`)
	expect("the new one", d, second, 200, "lab@example.com")
	expect("the first one, switched on again", d, first, 401, old)

	// The switch is on and the vault has no placeholder left: a new terminal
	// would not help, so the answer says what does.
	const again = "off and on again"
	control(d, "signOut", `{}`)
	expect("signed out", d, second, 401, again)
	cf.set(func() { cf.n = 0 })
	signIn(t, d, cf)
	control(d, "macSwitch", `{"on":true}`)
	expect("a copy after a new sign-in", d, second, 401, again)
	d = unlocked()
	control(d, "macSwitch", `{"on":true}`)
	expect("a copy after a new sign-in and an unlock", d, second, 401, again)
	third := control(d, "macSetup", `{}`)
	expect("switched off and on again", d, third, 200, "lab@example.com")
	expect("a copy, once there is a new one", d, second, 401, old)
}

// The app gives every vault that is on the same placeholder. The vault keeps it
// over a lock, and has none left once it is switched off.
func TestPlaceholderFromTheApp(t *testing.T) {
	d, cf := lab(t)
	signIn(t, d, cf)
	srv := httptest.NewServer(d.apiHandler())
	defer srv.Close()
	call := func(method, params string) *rpcResponse {
		return d.handle(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"`+method+`","params":`+params+`}`))
	}
	held := func() string {
		t.Helper()
		out := call("macHeld", `{}`)
		got, ok := out.Result.(map[string]string)
		if !ok {
			t.Fatalf("macHeld: %+v", out)
		}
		return got["token"]
	}
	hold := "cv-vault-" + strings.Repeat("ab", 32)
	if got := held(); got != "" {
		t.Fatalf("held before it was on: %q", got)
	}
	for _, bad := range []string{"cv-vault-ab", "cloudflare-token", hold + "\\n"} {
		if out := call("macSwitch", `{"on":true,"token":"`+bad+`"}`); out.Error == nil || held() != "" {
			t.Fatalf("took %q", bad)
		}
	}
	if out := call("macSwitch", `{"on":true,"token":"`+hold+`"}`); out.Error != nil {
		t.Fatal(out.Error.Message)
	}
	if held() != hold {
		t.Fatal("the vault does not have the app's placeholder")
	}
	if resp, body := send(t, "GET", srv.URL+"/client/v4/user", "Bearer "+hold); resp.StatusCode != 200 {
		t.Fatalf("on: %d %s", resp.StatusCode, body)
	}
	if raw, err := os.ReadFile(d.placeholderFile()); err != nil || string(raw) != hold {
		t.Fatalf("not kept for after a lock: %v", err)
	}
	if out := call("macSwitch", `{"on":false}`); out.Error != nil {
		t.Fatal(out.Error.Message)
	}
	if held() != "" {
		t.Fatal("switched off, the vault still has the placeholder")
	}
	if resp, body := send(t, "GET", srv.URL+"/client/v4/user", "Bearer "+hold); resp.StatusCode != 403 {
		t.Fatalf("off: %d %s", resp.StatusCode, body)
	}
}

// A vault that had the switch on before the vault's daemon knew of it keeps
// its placeholder.
func TestPlaceholderFromBefore(t *testing.T) {
	d, cf := lab(t)
	signIn(t, d, cf)
	hold := "cv-vault-" + strings.Repeat("ab", 32)
	if err := os.WriteFile(filepath.Join(d.dataDir, "placeholder"), []byte(hold), 0o600); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(d.apiHandler())
	defer srv.Close()
	// wrangler asks right after the unlock, a moment before the app does.
	time.AfterFunc(200*time.Millisecond, func() { _ = d.mac.set(true) })
	if resp, body := send(t, "GET", srv.URL+"/client/v4/user", "Bearer "+hold); resp.StatusCode != 200 {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

func send(t *testing.T, method, url, auth string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", auth)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// A method Cloudflare's API does not use is refused before the token is
// read: signed out it is still the method that is refused, and nothing is
// sent to Cloudflare.
func TestProxyMethods(t *testing.T) {
	d, cf := lab(t)
	srv := httptest.NewServer(d.apiHandler())
	defer srv.Close()
	hold, err := switchOn(d)
	if err != nil {
		t.Fatal(err)
	}
	refused := func(when string) {
		t.Helper()
		sent := len(cf.seen)
		for _, method := range []string{"TRACE", "CONNECT", "OPTIONS", "PROPFIND", "get"} {
			resp, body := send(t, method, srv.URL+"/client/v4/user", "Bearer "+hold)
			if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(body, "vault: method not allowed") {
				t.Errorf("%s, %s: %d %s", when, method, resp.StatusCode, body)
			}
		}
		if len(cf.seen) != sent {
			t.Errorf("%s: a refused method reached Cloudflare", when)
		}
	}
	refused("signed out")
	signIn(t, d, cf)
	refused("signed in")
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		if resp, _ := send(t, method, srv.URL+"/client/v4/user", "Bearer "+hold); resp.StatusCode != 200 {
			t.Errorf("%s: %d", method, resp.StatusCode)
		}
	}
}

// An answer that holds the token the proxy added does not reach the
// computer, in a header or in a small body of text.
func TestProxyTokenInAnswer(t *testing.T) {
	_, proxy, hold := proxyTo(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/client/v4/header":
			w.Header().Set("X-Echo", auth)
			_, _ = io.WriteString(w, `{"success":true}`)
		case "/client/v4/json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "result": strings.TrimPrefix(auth, "Bearer ")})
		case "/client/v4/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "you sent "+auth)
		case "/client/v4/trailer":
			w.Header().Set("Trailer", "X-Echo, X-Fine")
			_, _ = io.WriteString(w, "body")
			w.Header().Set("X-Echo", auth)
			w.Header().Set("X-Fine", "kept")
		}
	})
	for _, path := range []string{"/client/v4/header", "/client/v4/json", "/client/v4/text"} {
		resp, body := send(t, "GET", proxy+path, "Bearer "+hold)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "the answer from api.cloudflare.com contains the vault's token") {
			t.Errorf("%s: %d %s", path, resp.StatusCode, body)
		}
		if strings.Contains(body, "access-1") || strings.Contains(resp.Header.Get("X-Echo"), "access-1") {
			t.Errorf("%s: the token reached the computer", path)
		}
	}
	resp, body := send(t, "GET", proxy+"/client/v4/trailer", "Bearer "+hold)
	if resp.StatusCode != 200 || body != "body" || resp.Trailer.Get("X-Echo") != "" || resp.Trailer.Get("X-Fine") != "kept" {
		t.Errorf("trailer: %d %q %v", resp.StatusCode, body, resp.Trailer)
	}
	// A token that is not the vault's is the caller's own: its answer is not read.
	if resp, body := send(t, "GET", proxy+"/client/v4/json", "Bearer upload-token"); resp.StatusCode != 200 || !strings.Contains(body, "upload-token") {
		t.Errorf("the caller's own token: %d %s", resp.StatusCode, body)
	}
}

// Large answers and answers of unknown length are not held back: the first
// bytes reach the computer while Cloudflare is still sending.
func TestProxyStreams(t *testing.T) {
	const size = 1 << 20
	next := make(chan struct{})
	_, proxy, hold := proxyTo(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/client/v4/large" {
			w.Header().Set("Content-Length", fmt.Sprint(size))
		}
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-next:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(make([]byte, size-len("first\n")))
	})
	for _, path := range []string{"/client/v4/large", "/client/v4/stream"} {
		req, _ := http.NewRequest("GET", proxy+path, nil)
		req.Header.Set("Authorization", "Bearer "+hold)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(resp.Body)
		if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
			t.Fatalf("%s: first line %q %v", path, line, err)
		}
		select {
		case next <- struct{}{}: // Cloudflare was still waiting: the line came before the rest
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: the answer was held back", path)
		}
		n, _ := io.Copy(io.Discard, br)
		resp.Body.Close()
		if n != size-int64(len("first\n")) {
			t.Errorf("%s: %d bytes after the first line", path, n)
		}
	}
}

func TestDaemon(t *testing.T) {
	d, cf := lab(t)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.serve(ctx) }()
	dial := func(path string) net.Conn {
		t.Helper()
		for range 200 {
			if c, err := net.Dial("unix", path); err == nil {
				_ = c.SetDeadline(time.Now().Add(10 * time.Second))
				return c
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("nothing listens at %s", path)
		return nil
	}
	control := dial(d.control)
	defer control.Close()
	lines := bufio.NewScanner(control)
	next := func() string {
		t.Helper()
		if !lines.Scan() {
			t.Fatal("control closed")
		}
		if strings.Contains(lines.Text(), "access-1") {
			t.Fatal("the token is in a reply")
		}
		return lines.Text()
	}
	ask := func(method string) string {
		_, _ = io.WriteString(control, `{"jsonrpc":"2.0","id":1,"method":"`+method+`"}`+"\n")
		return next()
	}
	if got := ask("status"); !strings.Contains(got, `"signedIn":false`) {
		t.Fatal(got)
	}
	first := ask("macSetup")
	if !strings.Contains(first, `"token":"cv-vault-`) {
		t.Fatal(first)
	}
	if again := ask("macSetup"); !strings.Contains(again, `"token":"cv-vault-`) || again == first {
		t.Fatalf("switched on twice with the same placeholder: %s", again)
	}
	if got := ask("macSwitch"); !strings.Contains(got, "on is required") {
		t.Fatal(got)
	}
	cf.set(func() { cf.answer = "" })
	if got := ask("signIn"); !strings.Contains(got, labCode) || strings.Contains(got, "device-secret") {
		t.Fatal(got)
	}
	if got := next(); !strings.Contains(got, `"method":"signInDone"`) || !strings.Contains(got, `"signedIn":true`) {
		t.Fatal(got)
	}
	if got := ask("signOut"); !strings.Contains(got, `"signedIn":false`) {
		t.Fatal(got)
	}
	if got := ask("nothing"); !strings.Contains(got, "method not found") {
		t.Fatal(got)
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the daemon did not stop")
	}
}

// A token in an answer's body, however it comes, does not reach the computer.
func TestProxyTokenInBody(t *testing.T) {
	_, proxy, hold := proxyTo(t, echoUpstream("/client/v4", func(r *http.Request) string {
		return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}))
	echoCases(t, "access-1", func(path string, change func(*http.Request)) (*http.Response, error) {
		req, _ := http.NewRequest("GET", proxy+"/client/v4"+path, nil)
		req.Header.Set("Authorization", "Bearer "+hold)
		if change != nil {
			change(req)
		}
		return http.DefaultClient.Do(req)
	})
}

// echoUpstream is a service that gives back the token it was sent, in
// the ways a body or an early answer can carry it. token reads it from
// the request.
func echoUpstream(prefix string, token func(*http.Request) string) http.HandlerFunc {
	zip := func(s string) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		_, _ = io.WriteString(zw, s)
		_ = zw.Close()
		return b.Bytes()
	}
	return func(w http.ResponseWriter, r *http.Request) {
		tok := token(r)
		switch strings.TrimPrefix(r.URL.Path, prefix) {
		case "/split": // the token comes in two pieces
			_, _ = io.WriteString(w, "before "+tok[:len(tok)/2])
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
			_, _ = io.WriteString(w, tok[len(tok)/2:]+" after")
		case "/last": // the token is the very end of a long answer
			_, _ = w.Write(bytes.Repeat([]byte("x"), 200<<10))
			_, _ = io.WriteString(w, tok)
		case "/big": // no token, but many beginnings of one
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(echoBig(tok))
		case "/gzip", "/gzip-ok":
			if got := r.Header.Get("Accept-Encoding"); got != "gzip" {
				http.Error(w, "Accept-Encoding was "+got, http.StatusBadRequest)
				return
			}
			body := `{"ok":true}`
			if strings.HasSuffix(r.URL.Path, "/gzip") {
				body = `{"sent":"` + tok + `"}`
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(zip(body))
		case "/stored", "/stored-ok": // a file kept compressed, whatever was asked for
			body := `{"ok":true}`
			if strings.HasSuffix(r.URL.Path, "/stored") {
				body = `{"sent":"` + tok + `"}`
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(zip(body))
		case "/br":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Encoding", "br")
			_, _ = io.WriteString(w, "not readable here")
		case "/early":
			w.Header().Set("X-Echo", tok)
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("X-Echo")
			w.Header().Set("Link", "</style.css>; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			_, _ = io.WriteString(w, "done")
		default:
			http.NotFound(w, r)
		}
	}
}

// echoBig is a few megabytes without tok that hold its beginning many times.
func echoBig(tok string) []byte {
	return bytes.Repeat([]byte(tok[:len(tok)-1]+"\n"+tok[:1]), (5<<20)/(len(tok)+1))
}

// echoCases sends the requests echoUpstream answers through the proxy.
// get sends one with the vault's placeholder; tok is the vault's token.
func echoCases(t *testing.T, tok string, get func(path string, change func(*http.Request)) (*http.Response, error)) {
	t.Helper()
	read := func(path string, change func(*http.Request)) (*http.Response, string, error) {
		t.Helper()
		resp, err := get(path, change)
		if err != nil {
			return &http.Response{Header: http.Header{}}, "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		if strings.Contains(string(b), tok) {
			t.Errorf("%s: the token reached the caller", path)
		}
		return resp, string(b), err
	}
	// A token in a body of unknown length: the answer breaks off before it.
	for _, path := range []string{"/split", "/last"} {
		if _, body, err := read(path, nil); err == nil {
			t.Errorf("%s: the answer ended as if it were whole (%d bytes)", path, len(body))
		}
	}
	// A long answer without the token arrives as it was sent.
	if _, body, err := read("/big", nil); err != nil || body != string(echoBig(tok)) {
		t.Errorf("/big: %d bytes, %v", len(body), err)
	}
	// Compression is undone in the vault, whatever the caller asked for,
	// so a compressed answer is read like any other.
	asks := func(r *http.Request) { r.Header.Set("Accept-Encoding", "gzip, br") }
	if _, body, err := read("/gzip", asks); err == nil {
		t.Errorf("/gzip: the answer ended as if it were whole: %q", body)
	}
	if resp, body, err := read("/gzip-ok", asks); err != nil || body != `{"ok":true}` || resp.Header.Get("Content-Encoding") != "" {
		t.Errorf("/gzip-ok: %q %v, Content-Encoding %q", body, err, resp.Header.Get("Content-Encoding"))
	}
	// A part of a file is not asked for compressed. If it comes
	// compressed all the same, it is read when small, and passed on as it is.
	part := func(r *http.Request) { r.Header.Set("Range", "bytes=0-") }
	if resp, body, _ := read("/stored", part); resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "contains the vault's token") {
		t.Errorf("/stored: %d %q", resp.StatusCode, body)
	}
	if resp, body, err := read("/stored-ok", part); err != nil || resp.Header.Get("Content-Encoding") != "gzip" || !strings.HasPrefix(body, "\x1f\x8b") {
		t.Errorf("/stored-ok: %q %v, Content-Encoding %q", body, err, resp.Header.Get("Content-Encoding"))
	}
	if resp, body, _ := read("/br", part); resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "is compressed in a way the vault cannot read") {
		t.Errorf("/br: %d %q", resp.StatusCode, body)
	}
	// An early answer with the token is left out; one without it goes on.
	var early []string
	trace := &httptrace.ClientTrace{Got1xxResponse: func(_ int, h textproto.MIMEHeader) error {
		early = append(early, h.Get("X-Echo")+"|"+h.Get("Link"))
		return nil
	}}
	_, body, err := read("/early", func(r *http.Request) {
		*r = *r.WithContext(httptrace.WithClientTrace(r.Context(), trace))
	})
	if err != nil || body != "done" || len(early) != 1 || early[0] != "|</style.css>; rel=preload" {
		t.Errorf("/early: %q %v, early answers %q", body, err, early)
	}
}

// The scanner passes everything on at once except characters at the end that
// a token could be made of, and never the token, however the bytes are cut.
func TestEchoScan(t *testing.T) {
	const tok = "tok-0123456789"
	scan := func(src io.Reader) (string, error) {
		b, err := io.ReadAll(&echoScan{src: io.NopCloser(src), tokens: newEchoTokens(tok, "other-token"), atEnd: func() {}})
		return string(b), err
	}
	for _, text := range []string{"", "x", "plain text\n", "ends like a tok-0123", strings.Repeat("tok-012345678", 100), "tok-012345678tok-01234567", "other-toke"} {
		for name, src := range map[string]io.Reader{"whole": strings.NewReader(text), "byte by byte": iotest.OneByteReader(strings.NewReader(text)), "with the end": iotest.DataErrReader(strings.NewReader(text))} {
			if got, err := scan(src); err != nil || got != text {
				t.Errorf("%q %s: %q %v", text, name, got, err)
			}
		}
	}
	for _, text := range []string{tok, "a" + tok, tok + "b", strings.Repeat("y", 100<<10) + tok, "tok-tok-0123456789", "x other-token"} {
		for name, src := range map[string]io.Reader{"whole": strings.NewReader(text), "byte by byte": iotest.OneByteReader(strings.NewReader(text)), "in halves": iotest.HalfReader(strings.NewReader(text))} {
			got, err := scan(src)
			if err != errEcho || strings.Contains(got, tok) || strings.Contains(got, "other-token") {
				t.Errorf("%q %s: %d bytes passed, %v", text[max(0, len(text)-30):], name, len(got), err)
			}
		}
	}
	// A line is not kept waiting for the next one.
	pr, pw := io.Pipe()
	defer pw.Close()
	go func() { _, _ = io.WriteString(pw, "a line\n") }()
	s := &echoScan{src: pr, tokens: newEchoTokens(tok), atEnd: func() {}}
	p := make([]byte, 64)
	if n, err := s.Read(p); err != nil || string(p[:n]) != "a line\n" {
		t.Errorf("first read %q %v", p[:n], err)
	}
}

// An answer's last characters wait whatever they are, and a
// token with unusual characters is found wherever it is cut.
func TestPiecesOfAnAnswer(t *testing.T) {
	const edge = 32 << 10
	// The body is read in steps of 32 KiB.
	pieces := func(tok, text string) (sizes []int) {
		t.Helper()
		resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader(text)), ContentLength: -1}
		if err := checkEcho(resp, newEchoTokens(tok)); err != nil {
			t.Fatal(err)
		}
		p, got := make([]byte, edge), ""
		for {
			n, err := resp.Body.Read(p)
			got, sizes = got+string(p[:n]), append(sizes, n)
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
		}
		if got != text {
			t.Fatalf("%d bytes of %d", len(got), len(text))
		}
		return sizes
	}
	const tok = "vaultTokenForTests-0000.Only_1111"
	for n := 1; n < len(tok); n++ {
		text := strings.Repeat("!", edge-n) + tok[:n] + strings.Repeat("!", edge)
		if a, b := pieces(tok, text), pieces(strings.Repeat("Z", len(tok)), text); !slices.Equal(a, b) {
			t.Fatalf("%d characters: pieces of %v and of %v", n, a, b)
		}
	}
	for _, tok := range []string{tok, "pass word!with:others"} {
		for cut := range len(tok) {
			src := io.MultiReader(strings.NewReader("before\n"+tok[:cut]), strings.NewReader(tok[cut:]+" after"))
			out, err := io.ReadAll(&echoScan{src: io.NopCloser(src), tokens: newEchoTokens(tok), atEnd: func() {}})
			if err != errEcho || !strings.HasPrefix("before\n", string(out)) {
				t.Fatalf("%q cut at %d: passed on %q, %v", tok, cut, out, err)
			}
		}
	}
	// A body that breaks off does not end with what was waiting.
	src := io.MultiReader(strings.NewReader("a line\nabc"), iotest.ErrReader(io.ErrUnexpectedEOF))
	out, err := io.ReadAll(&echoScan{src: io.NopCloser(src), tokens: newEchoTokens(tok), atEnd: func() {}})
	if string(out) != "a line\n" || err != io.ErrUnexpectedEOF {
		t.Errorf("broken off: %q %v", out, err)
	}
}

// Answers full of text that looks like the token arrive byte for byte,
// however they are cut.
func TestAnswersThatLookLikeTheToken(t *testing.T) {
	r := rand.New(rand.NewPCG(7, 7))
	text := func(prefix string, n int) string {
		const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		b := []byte(prefix)
		for len(b) < n {
			b = append(b, chars[r.IntN(len(chars))])
		}
		return string(b)
	}
	for i := range 60 {
		prefix := []string{"cfut_", ""}[i%2]
		tok := text(prefix, []int{40, 93, 481}[i%3])
		var b bytes.Buffer
		for range 30 {
			raw := make([]byte, r.IntN(600))
			for j := range raw {
				raw[j] = byte(r.Uint32())
			}
			changed := []byte(tok)
			changed[r.IntN(len(tok))] = '-'
			b.WriteString([]string{
				text(prefix, len(tok)),
				string(changed),
				tok[:1+r.IntN(len(tok)-1)] + "!",
				base64.StdEncoding.EncodeToString(raw),
				string(raw),
				`{"token":"` + text(prefix, len(tok)) + `"}`,
			}[r.IntN(6)])
			b.WriteString([]string{"", "\n", " ", ","}[r.IntN(4)])
		}
		b.WriteString(tok[:len(tok)-1])
		want := b.Bytes()
		scan := func(answer []byte) ([]byte, error) {
			var parts []io.Reader
			for len(answer) > 0 {
				n := min(1+r.IntN(90), len(answer))
				parts, answer = append(parts, bytes.NewReader(answer[:n])), answer[n:]
			}
			return io.ReadAll(&echoScan{src: io.NopCloser(io.MultiReader(parts...)), tokens: newEchoTokens(tok), atEnd: func() {}})
		}
		if got, err := scan(want); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("answer %d: %d of %d bytes, %v", i, len(got), len(want), err)
		}
		if got, err := scan([]byte("before " + tok + " after")); !errors.Is(err, errEcho) || strings.Contains(string(got), tok) {
			t.Fatalf("answer %d: the token itself: %q %v", i, got, err)
		}
	}
}
