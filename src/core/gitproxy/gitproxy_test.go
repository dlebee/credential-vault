package gitproxy

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestDecide(t *testing.T) {
	hosts := map[string]Host{"github.com": {Push: true, Token: "gh"}, "readonly.test": {Push: false, Token: "vault"}}
	cases := []struct {
		method, path, svc string
		code              int
		push              bool
	}{
		{"GET", "/github.com/owner/repo.git/info/refs", "git-upload-pack", 0, false},
		{"POST", "/github.com/owner/repo.git/git-upload-pack", "", 0, false},
		{"GET", "/github.com/owner/repo.git/info/refs", "git-receive-pack", 0, true},
		{"POST", "/github.com/owner/repo.git/git-receive-pack", "", 0, true},
		{"POST", "/github.com/owner/repo.git/info/lfs/objects/batch", "", 0, false},
		{"PUT", "/github.com/owner/repo.git/info/lfs/objects/" + strings.Repeat("a", 64), "", 0, true},
		{"GET", "/github.com/owner/repo.git/info/lfs/objects/" + strings.Repeat("a", 64), "", 0, false},
		{"GET", "/github.com/api/user", "", 403, false},                 // REST API: never
		{"GET", "/github.com/user/repos", "", 403, false},               // web page
		{"GET", "/github.com/owner/repo.git/HEAD", "", 403, false},      // dumb HTTP file
		{"GET", "/github.com/owner/repo.git/info/refs", "", 403, false}, // dumb HTTP refs
		{"GET", "/github.com/owner/../../etc/info/refs", "git-upload-pack", 403, false},
		{"GET", "/evil.example/owner/repo.git/info/refs", "git-upload-pack", 403, false}, // not a vault host
		{"POST", "/github.com/owner/repo.git/info/refs", "git-upload-pack", 405, false},
		{"GET", "/github.com/owner/repo.git/git-upload-pack", "", 405, false},
		{"GET", "/readonly.test/o/r.git/info/refs", "git-upload-pack", 0, false},
		{"GET", "/readonly.test/o/r.git/info/refs", "git-receive-pack", 403, true}, // push switch off
		{"POST", "/readonly.test/o/r.git/git-receive-pack", "", 403, true},
		{"PUT", "/readonly.test/o/r.git/info/lfs/objects/" + strings.Repeat("b", 64), "", 403, true},
	}
	for _, c := range cases {
		d := Decide(c.method, c.path, c.svc, hosts)
		if d.Code != c.code || d.Push != c.push {
			t.Errorf("%s %s ?service=%s: code %d push %v (%s), want %d %v", c.method, c.path, c.svc, d.Code, d.Push, d.Reason, c.code, c.push)
		}
	}
}

// upstream is a stand-in git host: it records what it got and answers per path.
type upstream struct {
	mu   sync.Mutex
	auth []string
	hdrs []http.Header
	code int
}

func TestProxyAddsTokenAndHidesIt(t *testing.T) {
	up := &upstream{code: 200}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		up.mu.Lock()
		up.auth = append(up.auth, r.Header.Get("Authorization"))
		up.hdrs = append(up.hdrs, r.Header.Clone())
		code := up.code
		up.mu.Unlock()
		if strings.HasSuffix(r.URL.Path, "/info/lfs/objects/batch") {
			w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
			fmt.Fprintf(w, `{"objects":[{"oid":"x","actions":{"upload":{"href":"https://%s/o/r.git/info/lfs/objects/%s","header":{"Authorization":"RemoteAuth grant"}}, "download":{"href":"https://storage.example/presigned"}}}]}`, r.Host, strings.Repeat("c", 64))
			return
		}
		if code == 401 {
			w.Header().Set("WWW-Authenticate", `Basic realm="x"`)
		}
		w.Header().Set("Set-Cookie", "session=1")
		w.WriteHeader(code)
		io.WriteString(w, "pack data")
	}))
	defer srv.Close()
	var audits []string
	tokenCalls := 0
	p := &Proxy{
		Hosts: func() (map[string]Host, error) {
			return map[string]Host{"github.com": {URL: srv.URL, Push: true, Token: "gh"}, "ro.test": {URL: srv.URL, Token: "vault"}}, nil
		},
		Token: func(host string, h Host) (string, error) {
			tokenCalls++
			return "ghp_secret_" + h.Token, nil
		},
		Transport: srv.Client().Transport,
		Audit:     func(f string, a ...any) { audits = append(audits, fmt.Sprintf(f, a...)) },
	}
	front := httptest.NewServer(p)
	defer front.Close()

	get := func(method, path string, hdr map[string]string) (*http.Response, string) {
		req, _ := http.NewRequest(method, front.URL+path, strings.NewReader("body"))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(b)
	}

	// A clone request: the caller's own Authorization and cookies are replaced.
	res, body := get("GET", "/github.com/owner/repo.git/info/refs?service=git-upload-pack",
		map[string]string{"Authorization": "Basic YXR0YWNrZXI6eA==", "Cookie": "c=1", "X-CV-Token": "cv_local"})
	if res.StatusCode != 200 || body != "pack data" || res.Header.Get("Set-Cookie") != "" {
		t.Fatalf("clone: %d %q %v", res.StatusCode, body, res.Header)
	}
	want := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:ghp_secret_gh"))
	if up.auth[0] != want || up.hdrs[0].Get("Cookie") != "" || up.hdrs[0].Get("X-Cv-Token") != "" {
		t.Fatalf("upstream saw auth=%q cookie=%q", up.auth[0], up.hdrs[0].Get("Cookie"))
	}

	// Denied requests never reach the host, and never ask for a token.
	n, calls := len(up.auth), tokenCalls
	for _, path := range []string{"/github.com/api/user", "/github.com/owner/repo.git/HEAD", "/nothere.example/o/r.git/info/refs?service=git-upload-pack"} {
		if res, _ := get("GET", path, nil); res.StatusCode != 403 || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/plain") {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
	if res, body := get("POST", "/ro.test/o/r.git/git-receive-pack", nil); res.StatusCode != 403 || !strings.Contains(body, "pushing to ro.test is turned off") {
		t.Fatalf("push to a read-only host: %d %q", res.StatusCode, body)
	}
	if len(up.auth) != n || tokenCalls != calls {
		t.Fatal("a denied request reached the host or read the token")
	}

	// LFS batch: same-host hrefs come back through the Mac listener without
	// their per-action Authorization; other hosts' hrefs stay.
	_, body = get("POST", "/github.com/o/r.git/info/lfs/objects/batch", nil)
	if !strings.Contains(body, `"href":"http://`+strings.TrimPrefix(front.URL, "http://")+`/github.com/o/r.git/info/lfs/objects/`) ||
		strings.Contains(body, "RemoteAuth") || !strings.Contains(body, "https://storage.example/presigned") {
		t.Fatalf("lfs batch: %s", body)
	}

	// The host rejects the token: git gets a 403 with a message, never a 401.
	up.mu.Lock()
	up.code = 401
	up.mu.Unlock()
	res, body = get("GET", "/github.com/owner/repo.git/info/refs?service=git-upload-pack", nil)
	if res.StatusCode != 403 || res.Header.Get("WWW-Authenticate") != "" || !strings.Contains(body, "rejected the vault's token") {
		t.Fatalf("upstream 401: %d %v %q", res.StatusCode, res.Header, body)
	}
	if len(audits) == 0 || !strings.Contains(strings.Join(audits, "\n"), "DENY") {
		t.Fatalf("audits: %v", audits)
	}
	for _, a := range audits {
		if strings.Contains(a, "ghp_secret") {
			t.Fatalf("token in an audit line: %s", a)
		}
	}
}

func TestProxyWithoutToken(t *testing.T) {
	p := &Proxy{
		Hosts:     func() (map[string]Host, error) { return map[string]Host{"github.com": {Token: "gh", Push: true}}, nil },
		Token:     func(string, Host) (string, error) { return "", fmt.Errorf("GitHub CLI isn't signed in") },
		Transport: http.DefaultTransport,
	}
	front := httptest.NewServer(p)
	defer front.Close()
	res, err := http.Get(front.URL + "/github.com/o/r.git/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 503 || !strings.Contains(string(b), "isn't signed in") {
		t.Fatalf("%d %s", res.StatusCode, b)
	}
}

// The vault adds a token only to hosts its entries cover, and only that
// entry's token.
func TestTokenGoesOnlyToMatchingHosts(t *testing.T) {
	hosts := map[string]Host{
		"github.com":    {Token: "gh", Patterns: []string{"github.com"}, TokenKey: "github"},
		"dev.azure.com": {Token: "vault", Patterns: []string{"dev.azure.com", "*.visualstudio.com"}, TokenKey: "azure-devops", User: "pat"},
		"*.corp.test":   {Token: "vault", Patterns: []string{"*.corp.test"}, TokenKey: "_.corp.test"},
		"**.deep.test":  {Token: "vault", Patterns: []string{"**.deep.test"}, TokenKey: "__.deep.test"},
		"old.example":   {Token: "vault"}, // from before patterns: its own name only
	}
	cases := map[string]string{
		"github.com": "github.com", "dev.azure.com": "dev.azure.com", "myorg.visualstudio.com": "dev.azure.com",
		"git.corp.test": "*.corp.test", "x.y.deep.test": "**.deep.test", "a.deep.test": "**.deep.test", "old.example": "old.example",
		// not covered:
		"api.github.com": "", "gist.github.com": "", "visualstudio.com": "", "a.b.visualstudio.com": "", "corp.test": "",
		"a.b.corp.test": "", "deep.test": "", "evil.com": "", "github.com.evil.com": "", "evilgithub.com": "", "GITHUB.COM": "",
		"github.com:8443": "", "*.corp.test": "", "": "",
	}
	for host, want := range cases {
		key, _, ok := Lookup(hosts, host)
		if ok != (want != "") || key != want {
			t.Errorf("%q -> %q %v, want %q", host, key, ok, want)
		}
		d := Decide("GET", "/"+host+"/o/r.git/info/refs", "git-upload-pack", hosts)
		if (d.Code == 0) != (want != "") || d.Entry != want {
			t.Errorf("Decide %q: code %d entry %q, want %q", host, d.Code, d.Entry, want)
		}
	}
}

func TestProxyPicksEntryTokenUserAndUpstream(t *testing.T) {
	var mu sync.Mutex
	var got []string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, p, _ := r.BasicAuth()
		mu.Lock()
		got = append(got, r.Host+" "+u+":"+p+" "+r.URL.Path)
		mu.Unlock()
		io.WriteString(w, "ok")
	}))
	defer srv.Close()
	var asked []string
	p := &Proxy{
		Hosts: func() (map[string]Host, error) {
			return map[string]Host{
				"*.corp.test":   {Token: "vault", Patterns: []string{"*.corp.test"}, TokenKey: "_.corp.test", Upstreams: map[string]string{"git.corp.test": srv.URL}},
				"dev.azure.com": {Token: "vault", Patterns: []string{"dev.azure.com", "*.visualstudio.com"}, User: "pat", TokenKey: "azure-devops", Upstreams: map[string]string{"org.visualstudio.com": srv.URL}},
			}, nil
		},
		Token: func(host string, h Host) (string, error) {
			asked = append(asked, host+"="+h.TokenKey)
			return "tok-" + h.TokenKey, nil
		},
		Transport: srv.Client().Transport,
	}
	front := httptest.NewServer(p)
	defer front.Close()
	for _, path := range []string{"/git.corp.test/o/r.git/info/refs?service=git-upload-pack", "/org.visualstudio.com/p/_git/r/info/refs?service=git-upload-pack",
		"/a.b.corp.test/o/r.git/info/refs?service=git-upload-pack"} {
		res, err := http.Get(front.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if strings.HasPrefix(path, "/a.b.") != (res.StatusCode == 403) {
			t.Fatalf("%s: %d", path, res.StatusCode)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 || !strings.Contains(got[0], " x-access-token:tok-_.corp.test /o/r.git/info/refs") || !strings.Contains(got[1], " pat:tok-azure-devops /p/_git/r/info/refs") {
		t.Fatalf("upstream saw: %q", got)
	}
	if strings.Join(asked, " ") != "git.corp.test=_.corp.test org.visualstudio.com=azure-devops" {
		t.Fatalf("tokens asked: %v", asked)
	}
}

// An Entra token (Azure DevOps through az login) goes as Bearer, not Basic.
func TestProxySendsBearerWhenAsked(t *testing.T) {
	var auth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		w.Write([]byte("ok"))
	}))
	defer srv.Close()
	p := &Proxy{
		Hosts: func() (map[string]Host, error) {
			return map[string]Host{"dev.azure.com": {URL: srv.URL, Token: "az", Bearer: true}}, nil
		},
		Token:     func(string, Host) (string, error) { return "entra_token", nil },
		Transport: srv.Client().Transport,
		Audit:     func(string, ...any) {},
	}
	front := httptest.NewServer(p)
	defer front.Close()
	res, err := http.Get(front.URL + "/dev.azure.com/org/project/_git/repo/info/refs?service=git-upload-pack")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 200 || auth != "Bearer entra_token" {
		t.Fatalf("status %d, upstream auth %q", res.StatusCode, auth)
	}
}
