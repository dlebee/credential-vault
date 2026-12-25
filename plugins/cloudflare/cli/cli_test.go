package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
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

const (
	userToken    = "a-user-token-of-the-lab"
	accountToken = "cfat_an-account-token-of-the-lab"
)

// toServer sends every request to one test server, whatever host it names.
type toServer struct{ u *url.URL }

func (s toServer) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Header.Set("X-Test-Host", r.URL.Host)
	r.URL.Scheme, r.URL.Host = s.u.Scheme, s.u.Host
	return http.DefaultTransport.RoundTrip(r)
}

type cloudflare struct {
	mu     sync.Mutex
	seen   []*http.Request
	down   bool
	status string
}

func (c *cloudflare) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	c.seen = append(c.seen, r.Clone(context.Background()))
	down, status := c.down, c.status
	c.mu.Unlock()
	if down {
		w.WriteHeader(http.StatusBadGateway)
		return
	}
	reply := func(code int, result any) {
		w.Header().Set("Set-Cookie", "a=b")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"success": code == 200, "result": result, "errors": []any{}})
	}
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	verified := map[string]string{"status": status, "expires_on": "2030-01-02T00:00:00Z"}
	switch {
	case r.URL.Path == "/client/v4/user/tokens/verify" && tok == userToken,
		r.URL.Path == "/client/v4/accounts/acc/tokens/verify" && tok == accountToken:
		reply(200, verified)
	case r.URL.Path == "/client/v4/accounts" && (tok == userToken || tok == accountToken):
		reply(200, []map[string]string{{"id": "acc", "name": "Lab"}})
	case strings.HasPrefix(r.URL.Path, "/client/v4/echo"):
		reply(200, tok)
	default:
		reply(401, nil)
	}
}

func (c *cloudflare) last() *http.Request {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.seen[len(c.seen)-1]
}

func lab(t *testing.T) (*daemon, *cloudflare) {
	t.Helper()
	cf := &cloudflare{status: "active"}
	srv := httptest.NewServer(cf)
	t.Cleanup(srv.Close)
	u, _ := url.Parse(srv.URL)
	dir, err := os.MkdirTemp("/tmp", "cvcf")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	env := map[string]string{"CV_VAULT": "prod", "CV_DATA_DIR": filepath.Join(dir, "data"), "CV_CONTROL_SOCKET": filepath.Join(dir, "c"),
		"CV_CHANNEL_SECRET_SOCKET": filepath.Join(dir, "s"), "CV_CHANNEL_API_SOCKET": filepath.Join(dir, "a")}
	d, err := newDaemon(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	d.upstream = toServer{u}
	return d, cf
}

func TestSignIn(t *testing.T) {
	d, cf := lab(t)
	ctx := context.Background()
	for _, tok := range []string{userToken, accountToken + "\n"} {
		if err := d.signIn(ctx, []byte(tok)); err != nil {
			t.Fatal(err)
		}
		if got, _ := d.token(); got != strings.TrimSpace(tok) {
			t.Fatal("another token was kept")
		}
		st := d.status(ctx, false)
		if !st.SignedIn || len(st.Accounts) != 1 || st.Accounts[0] != "Lab" || st.Expires != "2 Jan 2030" {
			t.Fatalf("status %+v", st)
		}
	}
	if fi, err := os.Stat(d.tokenFile()); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("token file %v %v", fi, err)
	}
	for tok, want := range map[string]string{
		"a-token-cloudflare-does-not-know":  "Cloudflare rejected the token",
		"short":                             "not a Cloudflare API token",
		"two-lines-of-a-token\r\nX-Evil: 1": "not a Cloudflare API token",
	} {
		if err := d.signIn(ctx, []byte(tok)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v", tok, err)
		}
	}
	cf.status = "disabled"
	if err := d.signIn(ctx, []byte(userToken)); err == nil || !strings.Contains(err.Error(), "it is disabled") {
		t.Errorf("a disabled token: %v", err)
	}
	if got, _ := d.token(); got != accountToken {
		t.Fatal("a failed sign-in changed the vault's token")
	}
	// Cloudflare being away does not sign the vault out.
	cf.down = true
	if st := d.status(ctx, true); !st.SignedIn || !strings.Contains(st.Error, "could not be reached") {
		t.Fatalf("offline %+v", st)
	}
	if err := d.signOut(); err != nil {
		t.Fatal(err)
	}
	if st := d.status(ctx, false); st.SignedIn || st.Error != "" {
		t.Fatalf("signed out %+v", st)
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
	if err := d.signIn(context.Background(), []byte(userToken)); err != nil {
		t.Fatal(err)
	}
	if code, body := call("/client/v4/echo?a=1", "Bearer "+hold, nil); code != 200 || !strings.Contains(body, userToken) {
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
	if code, body := call("/client/v4/echo", "Bearer upload-token", nil); code != 200 || !strings.Contains(body, "upload-token") || strings.Contains(body, userToken) {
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
	d, _ := lab(t)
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
		if strings.Contains(lines.Text(), userToken) {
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
	secret := dial(d.secret)
	_, _ = secret.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(userToken))), userToken...))
	if ok, _ := io.ReadAll(secret); string(ok) != "ok\n" {
		t.Fatalf("secret %q", ok)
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
