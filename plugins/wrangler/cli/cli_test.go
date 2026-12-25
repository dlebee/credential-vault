package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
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
	hold, err := d.placeholder()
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
	if code, body := call("/client/v4/echo?a=1", "Bearer "+hold, nil); code != 200 || !strings.Contains(body, "access-1") {
		t.Fatalf("placeholder: %d %s", code, body)
	}
	got := cf.last()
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
	if got := ask("macSetup"); !strings.Contains(got, `"token":"cv-vault-`) {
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
