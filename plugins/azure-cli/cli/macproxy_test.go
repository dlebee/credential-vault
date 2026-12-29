package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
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
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"
)

const (
	labTenant = "11111111-1111-1111-1111-111111111111"
	labSub    = "22222222-2222-2222-2222-222222222222"
	realToken = "REAL-VAULT-TOKEN"
)

// tokenRunner is the vault's az: it hands out a token that names what it
// was asked for.
type tokenRunner struct {
	scriptRunner
	mu    sync.Mutex
	asked []string
	fail  string
	life  time.Duration
}

func (r *tokenRunner) Run(_ context.Context, _ string, args, _ []string, _ []byte) (Result, error) {
	get := func(flag string) string {
		for i, a := range args {
			if a == flag && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.asked = append(r.asked, get("--resource")+" "+get("--tenant"))
	if r.fail != "" {
		return Result{Stdout: []byte(r.fail)}, errors.New("exit 1: " + r.fail)
	}
	life := r.life
	if life == 0 {
		life = time.Hour
	}
	out, _ := json.Marshal(map[string]any{"accessToken": realToken + ":" + get("--resource"), "expires_on": time.Now().Add(life).Unix()})
	return Result{Stdout: out}, nil
}

func (r *tokenRunner) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.asked)
}

type macLab struct {
	d       *daemon
	runner  *tokenRunner
	id      *macIdentity
	addr    string // the channel, as az sees it
	client  *http.Client
	blocked map[string]bool

	mu   sync.Mutex
	seen []*http.Request
}

// newMacLab runs the proxy between a client and a fake Azure, with an
// egress that refuses the hosts in blocked.
func newMacLab(t *testing.T, azure http.HandlerFunc, blocked ...string) *macLab {
	t.Helper()
	l := &macLab{runner: &tokenRunner{}, blocked: map[string]bool{}}
	for _, b := range blocked {
		l.blocked[b] = true
	}
	// The fake Azure has a certificate of its own authority for any name.
	upstream, err := openMacIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		l.mu.Lock()
		l.seen = append(l.seen, r.Clone(context.Background()))
		l.mu.Unlock()
		azure(w, r)
	}))
	srv.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) { return upstream.leaf(h.ServerName) }}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	egress := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, _, _ := net.SplitHostPort(r.Host)
		if r.Method != http.MethodConnect || l.blocked[host] {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"refused","reason":"no rule"}`))
			return
		}
		up, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\n\r\n")
		go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
		go func() { _, _ = io.Copy(c, up); _ = c.Close() }()
	}))
	t.Cleanup(egress.Close)

	caFile := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(caFile, upstream.caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	l.d = newDaemon(config{Vault: "lab", ConfigDir: t.TempDir(), DataDir: t.TempDir(), Runner: l.runner, HTTPSProxy: egress.URL, SSLCertFile: caFile})
	l.d.mac.on.Store(true)
	if l.id, err = l.d.macIdentity(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- serveMac(ctx, ln, l.d) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serveMac: %v", err)
		}
	})
	l.addr = "http://" + ln.Addr().String()
	l.client = &http.Client{
		Transport:     &http.Transport{Proxy: http.ProxyURL(mustURL(t, l.addr)), TLSClientConfig: &tls.Config{RootCAs: l.pool(t)}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	t.Cleanup(l.client.CloseIdleConnections)
	return l
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func (l *macLab) pool(t *testing.T) *x509.CertPool {
	t.Helper()
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(l.id.caPEM) {
		t.Fatal("no CA")
	}
	return p
}

func (l *macLab) requests() []*http.Request {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]*http.Request(nil), l.seen...)
}

func (l *macLab) placeholder(t *testing.T, aud string) string {
	t.Helper()
	tok, err := l.id.accessPlaceholder(placeholderClaims{Audience: aud, Tenant: labTenant, Expires: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (l *macLab) do(t *testing.T, method, url string, headers map[string]string, body io.Reader) (int, string, http.Header) {
	t.Helper()
	req, err := http.NewRequest(method, url, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b), resp.Header
}

func ok(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"value":[]}`)) }

func TestAudienceTable(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		aud, host string
		want      bool
	}{
		{"https://management.core.windows.net/", "management.azure.com", true},
		{"https://management.azure.com", "management.azure.com", true},
		{"https://management.azure.com/", "westus.management.azure.com", true},
		{"https://management.azure.com/", "graph.microsoft.com", false},
		{"https://management.azure.com/", "management.azure.com.evil.example", false},
		{"https://management.azure.com/", "evilmanagement.azure.com", false},
		{"https://management.azure.com/", "site.scm.azurewebsites.net", false},
		{"https://vault.azure.net", "kv.vault.azure.net", true},
		{"https://vault.azure.net", "vault.azure.net", false},
		{"https://vault.azure.net", ".vault.azure.net", false},
		{"https://vault.azure.net", "a.b.vault.azure.net", false},
		{"https://vault.azure.net", "xvault.azure.net", false},
		{"https://storage.azure.com/", "acct.blob.core.windows.net", true},
		{"https://storage.azure.com/", "acct.vault.azure.net", false},
		{azureDevOpsResource, "dev.azure.com", true},
		{azureDevOpsResource, "vssps.dev.azure.com", true},
		{azureDevOpsResource, "app.vssps.visualstudio.com", true},
		{azureDevOpsResource, "x.app.online.visualstudio.com", false},
	} {
		a, known := audienceFor(tc.aud)
		if !known {
			t.Errorf("%s is not in the table", tc.aud)
			continue
		}
		if got := a.serves(tc.host); got != tc.want {
			t.Errorf("%s to %s: %v, want %v", tc.aud, tc.host, got, tc.want)
		}
	}
	for _, aud := range []string{"", "https://", "https://evil.example", "https://management.azure.com.evil.example", "api://x"} {
		if _, known := audienceFor(aud); known {
			t.Errorf("%q is in the table", aud)
		}
	}
}

func TestPlaceholders(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	id, err := openMacIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := id.accessPlaceholder(placeholderClaims{Audience: "https://vault.azure.net", Tenant: labTenant, Expires: time.Now().Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	again, err := openMacIdentity(dir) // the daemon restarted
	if err != nil {
		t.Fatal(err)
	}
	c, ours, err := again.readPlaceholder(tok, time.Now())
	if err != nil || !ours || c.Audience != "https://vault.azure.net" || c.Tenant != labTenant {
		t.Fatalf("read back %+v %v %v", c, ours, err)
	}
	if fi, err := os.Stat(filepath.Join(dir, "identity.pem")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("identity mode %v %v", fi, err)
	}
	other, err := openMacIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if _, ours, err := other.readPlaceholder(tok, time.Now()); !ours || err == nil {
		t.Fatal("another vault's placeholder was accepted")
	}
	// The audience cannot be rewritten.
	parts := strings.Split(tok, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"aud":"https://graph.microsoft.com/"}`))
	if _, ours, err := id.readPlaceholder(strings.Join(parts, "."), time.Now()); !ours || err == nil {
		t.Fatal("a rewritten placeholder was accepted")
	}
	for _, s := range []string{"", "eyJ.real.token", "abc"} {
		if _, ours, _ := id.readPlaceholder(s, time.Now()); ours {
			t.Fatalf("%q passed for a placeholder", s)
		}
	}
	if _, ours, err := id.readPlaceholder(placeholderMark+"x", time.Now()); !ours || err == nil {
		t.Fatal("a bare mark was accepted")
	}
	if id.isRefreshPlaceholder(tok) || !id.isRefreshPlaceholder(id.refreshPlaceholder()) {
		t.Fatal("refresh placeholder")
	}
}

func TestSwap(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "azure", Value: "1"})
		ok(w, r)
	})
	arm := l.placeholder(t, "https://management.core.windows.net/")
	code, body, h := l.do(t, "GET", "https://management.azure.com/subscriptions?api-version=1&x=a;b", map[string]string{
		"Authorization": "Bearer " + arm, "Cookie": "a=b", "X-Forwarded-For": "1.2.3.4", "Host": "evil.example",
	}, nil)
	if code != 200 || strings.Contains(body, realToken) {
		t.Fatalf("%d %s", code, body)
	}
	if h.Get("Set-Cookie") != "" {
		t.Error("the reply's cookie reached the Mac")
	}
	got := l.requests()[0]
	if got.Header.Get("Authorization") != "Bearer "+realToken+":https://management.core.windows.net/" {
		t.Errorf("Authorization %q", got.Header.Get("Authorization"))
	}
	if got.Header.Get("Cookie") != "" || got.Header.Get("X-Forwarded-For") != "" {
		t.Errorf("headers went through: %v", got.Header)
	}
	if got.Host != "management.azure.com" || got.URL.RawQuery != "api-version=1&x=a;b" {
		t.Errorf("host %q query %q", got.Host, got.URL.RawQuery)
	}
	if l.runner.asked[0] != "https://management.core.windows.net/ "+labTenant {
		t.Errorf("asked az for %q", l.runner.asked[0])
	}
	// The token is reused until shortly before it expires.
	l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + arm}, nil)
	if n := l.runner.count(); n != 1 {
		t.Errorf("az ran %d times", n)
	}
	l.d.forget()
	l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + arm}, nil)
	if n := l.runner.count(); n != 2 {
		t.Errorf("after a sign-in change az ran %d times", n)
	}

	// Azure DevOps' extension sends the token as a Basic password.
	ado := base64.StdEncoding.EncodeToString([]byte(":" + l.placeholder(t, azureDevOpsResource)))
	l.do(t, "GET", "https://dev.azure.com/org/_apis/projects", map[string]string{"Authorization": "Basic " + ado}, nil)
	seen := l.requests()
	if a := seen[len(seen)-1].Header.Get("Authorization"); a != "Bearer "+realToken+":"+azureDevOpsResource {
		t.Errorf("DevOps Authorization %q", a)
	}

	// Work across tenants: each auxiliary token is swapped too.
	l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + arm, auxHeader: "Bearer " + arm + ", Bearer " + arm}, nil)
	seen = l.requests()
	if a := seen[len(seen)-1].Header.Get(auxHeader); strings.Count(a, realToken) != 2 || strings.Contains(a, placeholderMark) {
		t.Errorf("auxiliary %q", a)
	}
}

func TestSwapRefusals(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	other, err := openMacIdentity(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := other.accessPlaceholder(placeholderClaims{Audience: "https://management.azure.com/"})
	arm := l.placeholder(t, "https://management.azure.com/")
	basic := func(s string) string { return "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+s)) }
	for name, tc := range map[string]struct {
		url, auth string
		code      int
		says      string
	}{
		"wrong host":        {"https://dev.azure.com/x", "Bearer " + arm, 403, "does not send a token"},
		"wrong host, basic": {"https://dev.azure.com/x", basic(arm), 403, "does not send a token"},
		"customer's host":   {"https://evil.scm.azurewebsites.net/x", "Bearer " + arm, 403, "does not send a token"},
		"another port":      {"https://management.azure.com:8443/x", "Bearer " + arm, 403, "does not send a token"},
		"unknown audience":  {"https://api.example/x", "Bearer " + l.placeholder(t, "api://mine"), 403, "gives no token for api://mine"},
		"another vault's":   {"https://management.azure.com/x", "Bearer " + foreign, 401, "did not make"},
		"refresh as access": {"https://management.azure.com/x", "Bearer " + l.id.refreshPlaceholder(), 401, "did not make"},
		"unknown scheme":    {"https://management.azure.com/x", "Token " + arm, 401, "form the vault does not know"},
	} {
		before := len(l.requests())
		code, body, _ := l.do(t, "GET", tc.url, map[string]string{"Authorization": tc.auth}, nil)
		if code != tc.code || !strings.Contains(body, tc.says) || strings.Contains(body, realToken) {
			t.Errorf("%s: %d %s", name, code, body)
		}
		if len(l.requests()) != before {
			t.Errorf("%s: the request went on to the host", name)
		}
	}
	if l.runner.count() != 0 {
		t.Errorf("az was asked for a token: %v", l.runner.asked)
	}
	// Someone else's credential goes on as it is and earns nothing.
	for _, auth := range []string{"Bearer eyJ.other.token", "Basic dXNlcjpwYXNz", "SharedKey acct:sig"} {
		l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": auth}, nil)
		seen := l.requests()
		if got := seen[len(seen)-1].Header.Get("Authorization"); got != auth {
			t.Errorf("%q became %q", auth, got)
		}
	}
	if l.runner.count() != 0 {
		t.Errorf("a foreign credential got a token: %v", l.runner.asked)
	}
}

func TestVaultTokenFailure(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	l.runner.fail = "AADSTS700082: the refresh token has expired, secret-detail-123"
	code, body, _ := l.do(t, "GET", "https://management.azure.com/x", map[string]string{"Authorization": "Bearer " + l.placeholder(t, "https://management.azure.com/")}, nil)
	if code != 401 || !strings.Contains(body, "vault lab") || !strings.Contains(body, "AADSTS700082") || strings.Contains(body, "secret-detail") {
		t.Fatalf("%d %s", code, body)
	}
}

func TestChallengeAndRefusalPassThrough(t *testing.T) {
	t.Parallel()
	const challenge = `Bearer authorization="https://login.microsoftonline.com/` + labTenant + `", resource="https://vault.azure.net"`
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") == "" {
			w.Header().Set("WWW-Authenticate", challenge)
			w.WriteHeader(401)
			return
		}
		ok(w, r)
	}, "blocked.vault.azure.net")
	code, _, h := l.do(t, "GET", "https://kv.vault.azure.net/secrets/a", nil, nil)
	if code != 401 || h.Get("WWW-Authenticate") != challenge {
		t.Fatalf("challenge %d %v", code, h)
	}
	if l.runner.count() != 0 {
		t.Fatal("a request without a sign-in got a token")
	}
	if code, _, _ = l.do(t, "GET", "https://kv.vault.azure.net/secrets/a", map[string]string{"Authorization": "Bearer " + l.placeholder(t, "https://vault.azure.net")}, nil); code != 200 {
		t.Fatalf("after the challenge %d", code)
	}
	code, body, _ := l.do(t, "GET", "https://blocked.vault.azure.net/secrets/a", nil, nil)
	if code != 403 || !strings.Contains(body, "vault lab has no network rule for blocked.vault.azure.net:443") {
		t.Fatalf("refused host %d %s", code, body)
	}
}

// Until the person switches it on, the channel gives nothing.
func TestSwitchedOff(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	arm := l.placeholder(t, "https://management.azure.com/")
	reply := string(l.d.handleRPC([]byte(`{"jsonrpc":"2.0","id":1,"method":"macSetup","params":{"on":false}}`)))
	if !strings.Contains(reply, `"ca":""`) || !strings.Contains(reply, `"profile":""`) {
		t.Fatalf("files while off: %s", reply)
	}
	for _, u := range []string{"https://management.azure.com/x", "https://login.microsoftonline.com/common/discovery/instance"} {
		code, body, _ := l.do(t, "GET", u, map[string]string{"Authorization": "Bearer " + arm}, nil)
		if code != 403 || !strings.Contains(body, "switched off for vault lab") {
			t.Errorf("%s: %d %s", u, code, body)
		}
	}
	if l.runner.count() != 0 || len(l.requests()) != 0 {
		t.Error("served while off")
	}
}

func TestOnlyConnect(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	resp, err := http.Post(l.addr+"/", "text/plain", strings.NewReader("x"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || len(l.requests()) != 0 {
		t.Fatalf("plain request %d", resp.StatusCode)
	}
}

func TestSignInAnswers(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	post := func(form url.Values) (int, map[string]any) {
		code, body, _ := l.do(t, "POST", "https://login.microsoftonline.com/"+labTenant+"/oauth2/v2.0/token", map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, strings.NewReader(form.Encode()))
		var m map[string]any
		if err := json.Unmarshal([]byte(body), &m); err != nil {
			t.Fatalf("%s: %v", body, err)
		}
		return code, m
	}
	code, m := post(url.Values{"grant_type": {"refresh_token"}, "refresh_token": {l.id.refreshPlaceholder()}, "scope": {"https://management.core.windows.net//.default offline_access openid profile"}})
	tok, _ := m["access_token"].(string)
	c, ours, err := l.id.readPlaceholder(tok, time.Now())
	if code != 200 || !ours || err != nil || c.Audience != "https://management.core.windows.net/" || c.Tenant != labTenant {
		t.Fatalf("token %d %v %+v %v", code, m, c, err)
	}
	for name, form := range map[string]url.Values{
		"other refresh token": {"grant_type": {"refresh_token"}, "refresh_token": {"0.real"}, "scope": {"https://vault.azure.net/.default"}},
		"sign-in code":        {"grant_type": {"authorization_code"}, "code": {"x"}},
		"service principal":   {"grant_type": {"client_credentials"}, "client_secret": {"x"}},
		"ssh certificate":     {"grant_type": {"refresh_token"}, "refresh_token": {l.id.refreshPlaceholder()}, "scope": {"https://pas.windows.net/x/.default"}, "token_type": {"ssh-cert"}},
	} {
		if code, m := post(form); code != 400 || m["access_token"] != nil || !strings.Contains(fmt.Sprint(m["error_description"]), "credential-vault") {
			t.Errorf("%s: %d %v", name, code, m)
		}
	}
	for path, want := range map[string]string{
		"/common/discovery/instance?api-version=1.1":               "tenant_discovery_endpoint",
		"/" + labTenant + "/v2.0/.well-known/openid-configuration": "token_endpoint",
	} {
		if code, body, _ := l.do(t, "GET", "https://login.microsoftonline.com"+path, nil, nil); code != 200 || !strings.Contains(body, want) {
			t.Errorf("%s: %d %s", path, code, body)
		}
	}
	if len(l.requests()) != 0 || l.runner.count() != 0 {
		t.Error("a sign-in request left the vault's proxy")
	}
}

func TestRegistryExchange(t *testing.T) {
	t.Parallel()
	forms := make(chan url.Values, 4)
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		forms <- r.PostForm
		ok(w, r)
	})
	send := func(host, tok string) (int, string) {
		code, body, _ := l.do(t, "POST", "https://"+host+"/oauth2/exchange", map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
			strings.NewReader(url.Values{"grant_type": {"access_token"}, "service": {host}, "access_token": {tok}}.Encode()))
		return code, body
	}
	if code, body := send("reg.azurecr.io", l.placeholder(t, "https://management.azure.com/")); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	if f := <-forms; !strings.HasPrefix(f.Get("access_token"), realToken) || f.Get("service") != "reg.azurecr.io" {
		t.Errorf("form %v", f)
	}
	if _, _ = send("reg.azurecr.io", "someone-elses"); (<-forms).Get("access_token") != "someone-elses" {
		t.Error("a foreign token was changed")
	}
	if code, _ := send("reg.azurecr.io", l.placeholder(t, "https://graph.microsoft.com/")); code != 403 {
		t.Errorf("Graph's token to a registry: %d", code)
	}
}

func TestStreaming(t *testing.T) {
	t.Parallel()
	next := make(chan struct{})
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/logs":
			_, _ = io.WriteString(w, "first\n")
			w.(http.Flusher).Flush()
			<-next
			_, _ = io.WriteString(w, "second\n")
		case "/upload":
			br := bufio.NewReader(r.Body)
			line, _ := br.ReadString('\n')
			if line == "part one\n" {
				close(next) // the first part arrived before the rest was sent
			}
			n, _ := io.Copy(io.Discard, br)
			fmt.Fprintf(w, "%d", n)
		case "/exec":
			c, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer c.Close()
			_, _ = io.WriteString(c, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			line, _ := buf.ReadString('\n')
			_, _ = io.WriteString(c, "echo "+line)
		}
	})
	auth := "Bearer " + l.placeholder(t, "https://management.azure.com/")

	req, _ := http.NewRequest("GET", "https://management.azure.com/logs", nil)
	req.Header.Set("Authorization", auth)
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("first line %q %v", line, err)
	}
	next <- struct{}{}
	if line, _ := br.ReadString('\n'); line != "second\n" {
		t.Fatalf("second line %q", line)
	}
	resp.Body.Close()

	pr, pw := io.Pipe()
	go func() {
		_, _ = io.WriteString(pw, "part one\n")
		<-next
		_, _ = pw.Write(bytes.Repeat([]byte("x"), 3<<20))
		_ = pw.Close()
	}()
	if code, body, _ := l.do(t, "PUT", "https://management.azure.com/upload", map[string]string{"Authorization": auth}, pr); code != 200 || body != fmt.Sprint(3<<20) {
		t.Fatalf("upload %d %s", code, body)
	}

	raw, err := net.Dial("tcp", strings.TrimPrefix(l.addr, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(raw, "CONNECT management.azure.com:443 HTTP/1.1\r\nHost: management.azure.com:443\r\n\r\n")
	rb := bufio.NewReader(raw)
	if cr, err := http.ReadResponse(rb, &http.Request{Method: "CONNECT"}); err != nil || cr.StatusCode != 200 {
		t.Fatalf("CONNECT %v %v", cr, err)
	}
	tc := tls.Client(raw, &tls.Config{RootCAs: l.pool(t), ServerName: "management.azure.com"})
	fmt.Fprintf(tc, "GET /exec HTTP/1.1\r\nHost: management.azure.com\r\nAuthorization: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", auth)
	tb := bufio.NewReader(tc)
	up, err := http.ReadResponse(tb, nil)
	if err != nil || up.StatusCode != 101 {
		t.Fatalf("upgrade %v %v", up, err)
	}
	fmt.Fprint(tc, "hello\n")
	if line, err := tb.ReadString('\n'); err != nil || line != "echo hello\n" {
		t.Fatalf("after the upgrade %q %v", line, err)
	}
	seen := l.requests()
	if a := seen[len(seen)-1].Header.Get("Authorization"); !strings.HasPrefix(a, "Bearer "+realToken) {
		t.Errorf("upgrade Authorization %q", a)
	}
}

// A method az does not send is refused inside the tunnel before the
// vault's az is asked for a token, and nothing is sent to Azure.
func TestMethods(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, ok)
	auth := map[string]string{"Authorization": "Bearer " + l.placeholder(t, "https://management.core.windows.net/")}
	for _, method := range []string{"TRACE", "PROPFIND", "MERGE", "get"} {
		code, body, _ := l.do(t, method, "https://management.azure.com/subscriptions", auth, nil)
		if code != http.StatusMethodNotAllowed || !strings.Contains(body, "vault: method not allowed") {
			t.Errorf("%s: %d %s", method, code, body)
		}
		if code, _, _ := l.do(t, method, "https://login.microsoftonline.com/common/discovery/instance", nil, nil); code != http.StatusMethodNotAllowed {
			t.Errorf("%s to a sign-in host: %d", method, code)
		}
	}
	// CONNECT opens the tunnel and is nothing else: inside one it is refused.
	raw, err := net.Dial("tcp", strings.TrimPrefix(l.addr, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(raw, "CONNECT management.azure.com:443 HTTP/1.1\r\nHost: management.azure.com:443\r\n\r\n")
	if cr, err := http.ReadResponse(bufio.NewReader(raw), &http.Request{Method: "CONNECT"}); err != nil || cr.StatusCode != 200 {
		t.Fatalf("CONNECT %v %v", cr, err)
	}
	tc := tls.Client(raw, &tls.Config{RootCAs: l.pool(t), ServerName: "management.azure.com"})
	fmt.Fprintf(tc, "CONNECT management.azure.com:443 HTTP/1.1\r\nHost: management.azure.com:443\r\nAuthorization: %s\r\n\r\n", auth["Authorization"])
	if in, err := http.ReadResponse(bufio.NewReader(tc), &http.Request{Method: "CONNECT"}); err != nil || in.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT inside the tunnel %v %v", in, err)
	}
	if n := l.runner.count(); n != 0 {
		t.Errorf("az was asked for a token %d times for refused methods", n)
	}
	if n := len(l.requests()); n != 0 {
		t.Errorf("%d refused requests reached Azure", n)
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"} {
		if code, body, _ := l.do(t, method, "https://management.azure.com/subscriptions", auth, nil); code != 200 {
			t.Errorf("%s: %d %s", method, code, body)
		}
	}
}

// An answer that holds a token the proxy put in the request does not
// reach the Mac: in a header, or in a small body of text, whichever of
// the request's tokens it is.
func TestTokenInAnswer(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/header":
			w.Header().Set("X-Echo", auth)
			ok(w, r)
		case "/json":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"sent": strings.TrimPrefix(auth, "Bearer ")})
		case "/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "you sent "+auth)
		case "/auxiliary":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"sent": r.Header.Get(auxHeader)})
		case "/oauth2/exchange":
			_ = r.ParseForm()
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]string{"refresh_token": r.PostForm.Get("access_token")})
		case "/trailer":
			w.Header().Set("Trailer", "X-Echo, X-Fine")
			_, _ = io.WriteString(w, "body")
			w.Header().Set("X-Echo", auth)
			w.Header().Set("X-Fine", "kept")
		}
	})
	arm := l.placeholder(t, "https://management.core.windows.net/")
	form := map[string]string{"Content-Type": "application/x-www-form-urlencoded"}
	exchange := func(tok string) io.Reader {
		return strings.NewReader(url.Values{"grant_type": {"access_token"}, "service": {"reg.azurecr.io"}, "access_token": {tok}}.Encode())
	}
	for name, c := range map[string]struct {
		method, url string
		headers     map[string]string
		body        io.Reader
	}{
		"header":    {"GET", "https://management.azure.com/header", map[string]string{"Authorization": "Bearer " + arm}, nil},
		"json":      {"GET", "https://management.azure.com/json", map[string]string{"Authorization": "Bearer " + arm}, nil},
		"text":      {"POST", "https://management.azure.com/text", map[string]string{"Authorization": "Bearer " + arm}, nil},
		"auxiliary": {"GET", "https://management.azure.com/auxiliary", map[string]string{"Authorization": "Bearer mine", auxHeader: "Bearer " + arm}, nil},
		"exchange":  {"POST", "https://reg.azurecr.io/oauth2/exchange", form, exchange(arm)},
	} {
		code, body, h := l.do(t, c.method, c.url, c.headers, c.body)
		host := mustURL(t, c.url).Host
		if code != http.StatusBadGateway || !strings.Contains(body, "the answer from "+host+" contains the vault's token") {
			t.Errorf("%s: %d %s", name, code, body)
		}
		if strings.Contains(body, realToken) || strings.Contains(h.Get("X-Echo"), realToken) {
			t.Errorf("%s: the token reached the Mac", name)
		}
	}
	req, _ := http.NewRequest("GET", "https://management.azure.com/trailer", nil)
	req.Header.Set("Authorization", "Bearer "+arm)
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(b) != "body" || resp.Trailer.Get("X-Echo") != "" || resp.Trailer.Get("X-Fine") != "kept" {
		t.Errorf("trailer: %q %v", b, resp.Trailer)
	}
	// Credentials that are not the vault's are the caller's own: their
	// answers are not read.
	if code, body, _ := l.do(t, "GET", "https://management.azure.com/json", map[string]string{"Authorization": "Bearer mine"}, nil); code != 200 || !strings.Contains(body, "mine") {
		t.Errorf("the caller's own token: %d %s", code, body)
	}
	if code, body, _ := l.do(t, "POST", "https://reg.azurecr.io/oauth2/exchange", form, exchange("someone-elses")); code != 200 || !strings.Contains(body, "someone-elses") {
		t.Errorf("the caller's own exchange: %d %s", code, body)
	}
}

// A large answer of a known length is not held back either: its first
// bytes reach the Mac while Azure is still sending.
func TestLargeAnswerStreams(t *testing.T) {
	t.Parallel()
	const size = 1 << 20
	next := make(chan struct{})
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", fmt.Sprint(size))
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-next:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(make([]byte, size-len("first\n")))
	})
	req, _ := http.NewRequest("GET", "https://management.azure.com/large", nil)
	req.Header.Set("Authorization", "Bearer "+l.placeholder(t, "https://management.azure.com/"))
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
		t.Fatalf("first line %q %v", line, err)
	}
	select {
	case next <- struct{}{}: // Azure was still waiting: the line came before the rest
	case <-time.After(10 * time.Second):
		t.Fatal("the answer was held back")
	}
	if n, _ := io.Copy(io.Discard, br); n != size-int64(len("first\n")) {
		t.Errorf("%d bytes after the first line", n)
	}
}

// profileJSON is an az profile as the vault's az writes it.
func profileJSON() string {
	sub := func(id, user, env string, def bool) string {
		return fmt.Sprintf(`{"id":%q,"name":"Lab","state":"Enabled","user":{"name":%q,"type":"user","extra":"private"},"isDefault":%v,"tenantId":%q,"environmentName":%q,"homeTenantId":%q,"managedByTenants":[]}`, id, user, def, labTenant, env, labTenant)
	}
	return "\ufeff" + `{"installationId":"vault-only-id","subscriptions":[` + strings.Join([]string{
		sub("33333333-3333-3333-3333-333333333333", "other@example.com", "AzureCloud", false),
		sub(labSub, "lab@example.com", "AzureCloud", true),
		sub("55555555-5555-5555-5555-555555555555", "lab@example.com", "AzureChinaCloud", false),
	}, ",") + `]}`
}

func TestMacSetup(t *testing.T) {
	t.Parallel()
	d := newDaemon(config{Vault: "lab", ConfigDir: t.TempDir(), DataDir: t.TempDir(), Runner: &scriptRunner{}})
	out, err := d.macSetup()
	if err != nil || out.SignedIn || out.Profile != "" || out.Cache != "" || out.CA == "" {
		t.Fatalf("signed out %+v %v", out, err)
	}
	if err := os.WriteFile(filepath.Join(d.cfg.ConfigDir, "azureProfile.json"), []byte(profileJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err = d.macSetup(); err != nil || !out.SignedIn {
		t.Fatalf("signed in %+v %v", out, err)
	}
	var prof azProfile
	if err := json.Unmarshal([]byte(out.Profile), &prof); err != nil {
		t.Fatal(err)
	}
	if len(prof.Subscriptions) != 1 || prof.Subscriptions[0].ID != labSub || !prof.Subscriptions[0].IsDefault {
		t.Errorf("subscriptions %+v", prof.Subscriptions)
	}
	if strings.Contains(out.Profile, "vault-only-id") || strings.Contains(out.Profile, "private") {
		t.Errorf("profile %s", out.Profile)
	}
	id, _ := d.macIdentity()
	if !strings.Contains(out.Cache, id.refreshPlaceholder()) {
		t.Error("the cache has no refresh placeholder")
	}
	if b, _ := pem.Decode([]byte(out.CA)); b == nil || b.Type != "CERTIFICATE" || strings.Contains(out.CA, "KEY") || strings.Contains(out.CA, "SECRET") {
		t.Errorf("ca %s", out.CA)
	}
}

// The Mac's own az, against a fake Azure, in a folder of its own.
func TestMacsOwnAZ(t *testing.T) {
	az, err := exec.LookPath("az")
	if err != nil {
		t.Skip("az is not installed on this machine")
	}
	l := newMacLab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		auth := r.Header.Get("Authorization")
		switch {
		case r.Host == "kv.vault.azure.net" && auth == "":
			w.Header().Set("WWW-Authenticate", `Bearer authorization="https://login.microsoftonline.com/`+labTenant+`", resource="https://vault.azure.net"`)
			w.WriteHeader(401)
		case !strings.HasPrefix(auth, "Bearer "+realToken):
			w.WriteHeader(401)
		case r.Host == "kv.vault.azure.net":
			fmt.Fprint(w, `{"value":"fake-secret","id":"https://kv.vault.azure.net/secrets/demo/0123456789abcdef0123456789abcdef","attributes":{"enabled":true}}`)
		case strings.Contains(strings.ToLower(r.URL.Path), "/resourcegroups"):
			fmt.Fprintf(w, `{"value":[{"id":"/subscriptions/%s/resourceGroups/rg-lab","name":"rg-lab","location":"eastus"}]}`, labSub)
		default:
			fmt.Fprint(w, `{"value":[]}`)
		}
	}, "blocked.vault.azure.net", "raw.githubusercontent.com", "dc.services.visualstudio.com")
	if err := os.WriteFile(filepath.Join(l.d.cfg.ConfigDir, "azureProfile.json"), []byte(profileJSON()), 0o600); err != nil {
		t.Fatal(err)
	}
	files, err := l.d.macSetup()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, body := range map[string]string{
		"azureProfile.json": files.Profile, "msal_token_cache.json": files.Cache, "ca.pem": files.CA,
		"config": "[core]\ncollect_telemetry = false\noutput = json\n[auto-upgrade]\nenable = no\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ca := filepath.Join(dir, "ca.pem")
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, az, args...)
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"), "HOME=" + t.TempDir(), "AZURE_CONFIG_DIR=" + dir, "AZURE_EXTENSION_DIR=" + filepath.Join(dir, "none"),
			"HTTPS_PROXY=" + l.addr, "https_proxy=" + l.addr, "REQUESTS_CA_BUNDLE=" + ca, "SSL_CERT_FILE=" + ca,
		}
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	if out, err := run("group", "list", "--query", "[].name", "-o", "tsv"); err != nil || strings.TrimSpace(out) != "rg-lab" {
		t.Fatalf("az group list: %v\n%s", err, out)
	}
	if out, err := run("keyvault", "secret", "show", "--vault-name", "kv", "--name", "demo", "--query", "value", "-o", "tsv"); err != nil || strings.TrimSpace(out) != "fake-secret" {
		t.Fatalf("az keyvault secret show: %v\n%s", err, out)
	}
	if out, err := run("keyvault", "secret", "show", "--vault-name", "blocked", "--name", "demo"); err == nil || !strings.Contains(out, "has no network rule for blocked.vault.azure.net:443") {
		t.Fatalf("a refused host: %v\n%s", err, out)
	}
	if out, err := run("account", "get-access-token", "--query", "accessToken", "-o", "tsv"); err != nil || !strings.Contains(out, placeholderMark) {
		t.Fatalf("az account get-access-token: %v\n%s", err, out)
	}
	err = filepath.WalkDir(dir, func(p string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		if b, _ := os.ReadFile(p); bytes.Contains(b, []byte(realToken)) {
			t.Errorf("%s holds the vault's token", p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// A token in an answer's body, however it comes, does not reach the Mac.
func TestTokenInBody(t *testing.T) {
	t.Parallel()
	l := newMacLab(t, echoUpstream("", func(r *http.Request) string {
		return strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	}))
	arm := l.placeholder(t, "https://management.core.windows.net/")
	echoCases(t, realToken+":https://management.core.windows.net/", func(path string, change func(*http.Request)) (*http.Response, error) {
		req, _ := http.NewRequest("GET", "https://management.azure.com"+path, nil)
		req.Header.Set("Authorization", "Bearer "+arm)
		if change != nil {
			change(req)
		}
		return l.client.Do(req)
	})
	// A request without a token of the vault's keeps what it asked for.
	req, _ := http.NewRequest("GET", "https://management.azure.com/gzip-ok", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := l.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if b, _ := io.ReadAll(resp.Body); resp.Header.Get("Content-Encoding") != "gzip" || !strings.HasPrefix(string(b), "\x1f\x8b") {
		t.Errorf("the caller's own request: Content-Encoding %q, %q", resp.Header.Get("Content-Encoding"), b)
	}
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
	const tok = "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9.eyJsYWIiOnRydWV9.not-a_real-signature"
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
		prefix := []string{"eyJ0eXAiOiJKV1QiLCJhbGci", ""}[i%2]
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
