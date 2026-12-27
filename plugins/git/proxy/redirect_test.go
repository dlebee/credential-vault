package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// noFollow sends one request and returns the answer without following it.
func noFollow(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	cli := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// Where a git host's redirect ends up for a caller that sends the local
// token: back at the channel, or nowhere.
func TestRedirects(t *testing.T) {
	const refs = "info/refs?service=git-upload-pack"
	cases := []struct {
		name, method, path, to string
		status                 int
		want                   string // path at the channel, or part of the refusal
	}{
		{"renamed", "GET", refs, "https://" + lfsTestHost + "/new/r.git/" + refs, 301, "/new/r.git/" + refs},
		{"relative path", "GET", refs, "/new/r.git/" + refs, 302, "/new/r.git/" + refs},
		{"relative to the page", "GET", refs, "refs?service=git-upload-pack&x=1", 307, "/o/r.git/info/refs?service=git-upload-pack&x=1"},
		{"no scheme", "GET", refs, "//" + lfsTestHost + "/new/r.git/" + refs, 308, "/new/r.git/" + refs},
		{"http and a port", "GET", refs, "http://" + strings.ToUpper(lfsTestHost) + ":80/new/r.git/" + refs, 302, "/new/r.git/" + refs},
		{"with a user name", "GET", refs, "https://u:p@" + lfsTestHost + "/new/r.git/" + refs, 302, "/new/r.git/" + refs},
		{"rare status", "GET", refs, "https://" + lfsTestHost + "/new/r.git/" + refs, 300, "/new/r.git/" + refs},
		{"fetch", "POST", "git-upload-pack", "/new/r.git/git-upload-pack", 307, "/new/r.git/git-upload-pack"},
		{"batch", "POST", "info/lfs/objects/batch", "/new/r.git/info/lfs/objects/batch", 308, "/new/r.git/info/lfs/objects/batch"},
		{"object", "GET", "info/lfs/objects/" + lfsTestOID, "/new/r.git/info/lfs/objects/" + lfsTestOID, 302, "/new/r.git/info/lfs/objects/" + lfsTestOID},

		{"sign-in page", "GET", refs, "/users/sign_in", 302, "not a git address"},
		{"dots", "GET", refs, "https://" + lfsTestHost + "/a/%2e%2e/r.git/" + refs, 302, "not a git address"},
		{"to a push", "GET", refs, "/o/r.git/info/refs?service=git-receive-pack", 302, "pushing to " + lfsTestHost + " is turned off"},
		{"another host", "GET", refs, "https://evil.example/o/r.git/" + refs, 302, "sent this request on to evil.example, "},
		{"another host, no scheme", "GET", refs, "//evil.example/o/r.git/" + refs, 302, "sent this request on to evil.example, "},
		{"another host, rare status", "GET", refs, "https://evil.example/o/r.git/" + refs, 305, "sent this request on to evil.example, "},
		{"another port", "GET", refs, "https://" + lfsTestHost + ":8443/o/r.git/" + refs, 302, "sent this request on to " + lfsTestHost + ":8443, "},
		{"this machine", "GET", refs, "http://127.0.0.1:1/o/r.git/" + refs, 302, "sent this request on to 127.0.0.1:1, "},
		{"batch to another host", "POST", "info/lfs/objects/batch", "https://evil.example/x", 307, "sent this request on to evil.example, "},
		{"object to another host, with the local token", "GET", "info/lfs/objects/" + lfsTestOID, "https://storage.example.net/x?sig=1", 302, "sent this request on to storage.example.net, "},
		{"another scheme", "GET", refs, "ftp://evil.example/x", 302, "cannot read"},
		{"not an address", "GET", refs, "http://[bad/", 302, "cannot read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Location", tc.to)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, "moved to "+tc.to)
			}, pushDenied, lfsTestHost)
			var body io.Reader
			if tc.method == "POST" {
				body = strings.NewReader(`{"operation":"download"}`)
			}
			req, _ := http.NewRequest(tc.method, px.URL+answerRepo+tc.path, body)
			req.Header.Set("X-CV-Token", cfg.store.local())
			req.Header.Set("Content-Type", lfsJSONType)
			resp, got := noFollow(t, req)
			if strings.HasPrefix(tc.want, "/") {
				if want := px.URL + "/" + lfsTestHost + tc.want; resp.StatusCode != tc.status || resp.Header.Get("Location") != want || got != "" {
					t.Fatalf("%d to %q %q, want %d to %q", resp.StatusCode, resp.Header.Get("Location"), got, tc.status, want)
				}
				return
			}
			if resp.StatusCode != http.StatusForbidden || resp.Header.Get("Location") != "" || !strings.HasPrefix(got, "vault: ") || !strings.Contains(got, tc.want) {
				t.Fatalf("%d to %q: %s", resp.StatusCode, resp.Header.Get("Location"), got)
			}
		})
	}
}

// Location on an answer that is no redirect is not passed on.
func TestLocationWithoutARedirect(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://evil.example/locks/1")
		lfsJSON(w, 201, map[string]any{"lock": map[string]string{"id": "1"}})
	}, pushAllow, lfsTestHost)
	resp, body := lfsDo(t, cfg, http.MethodPost, px.URL+answerRepo+"info/lfs/locks", `{"path":"a"}`)
	if resp.StatusCode != 201 || resp.Header.Get("Location") != "" || !strings.Contains(body, `"id":"1"`) {
		t.Fatalf("%d %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
}

// Only requests to this machine's own address are served, so a web page
// that points its name at the channel gets nothing.
func TestHostHeaderIsLoopback(t *testing.T) {
	reached := 0
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { reached++ }, pushDenied, lfsTestHost)
	for host, ok := range map[string]bool{
		"127.0.0.1": true, "127.0.0.1:1234": true, "localhost": true, "LocalHost:80": true, "[::1]": true, "[::1]:99": true, ticketHost + ":7": true,
		"evil.example": false, "evil.example:1234": false, "localhost.evil.example": false, "127.0.0.1.evil.example": false, "x127.0.0.1": false, "127.0.0.2": false, "[::2]": false, "localhost:": false, lfsTestHost: false,
	} {
		before := reached
		req, _ := http.NewRequest(http.MethodGet, px.URL+answerRepo+"info/refs?service=git-upload-pack", nil)
		req.Host = host
		req.Header.Set("X-CV-Token", cfg.store.local())
		resp, body := noFollow(t, req)
		if got := resp.StatusCode == 200 && reached == before+1; got != ok || (!ok && (resp.StatusCode != 400 || reached != before)) {
			t.Errorf("Host %q: status %d %s", host, resp.StatusCode, body)
		}
	}
}

// A ticket stands for the local token for one download and nothing else.
func TestDownloadTicket(t *testing.T) {
	var seen []string
	to := ""
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(302)
			return
		}
		_, _ = io.WriteString(w, "hello")
	}, pushAllow, lfsTestHost)
	object := "/o/r.git/info/lfs/objects/" + lfsTestOID
	c := channel{addr: strings.TrimPrefix(px.URL, "http://"), host: lfsTestHost, local: cfg.store.local(), now: time.Now()}
	ticket := func(c channel, path, query string) string {
		return c.ticketLink(&url.URL{Path: path, RawQuery: query})
	}
	good := ticket(c, object, "a=1&b=%2F")
	do := func(method, link, token string) (*http.Response, string) {
		req, err := http.NewRequest(method, link, nil)
		if err != nil {
			t.Fatal(err)
		}
		if token != "" {
			req.Header.Set("X-CV-Token", token)
		}
		return noFollow(t, req)
	}

	if resp, body := do("GET", good, ""); resp.StatusCode != 200 || body != "hello" {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
	if want := "GET " + object + "?a=1&b=%2F"; len(seen) != 1 || seen[0] != want {
		t.Fatalf("the git host saw %q, want %q", seen, want)
	}

	seen = nil
	old := c
	old.now = c.now.Add(-ticketTime - time.Second)
	other := c
	other.local = "another"
	for name, q := range map[string][2]string{
		"another method":    {"PUT", good},
		"another object":    {"GET", strings.Replace(good, "/objects/4d", "/objects/4e", 1)},
		"another repo":      {"GET", strings.Replace(good, "/o/r.git", "/o/s.git", 1)},
		"another query":     {"GET", strings.Replace(good, "a=1", "a=2", 1)},
		"later end":         {"GET", strings.Replace(good, ticketParam+"1", ticketParam+"2", 1)},
		"expired":           {"GET", ticket(old, object, "")},
		"another key":       {"GET", ticket(other, object, "")},
		"not an object":     {"GET", ticket(c, "/o/r.git/info/refs", "service=git-upload-pack")},
		"no ticket":         {"GET", px.URL + "/" + lfsTestHost + object},
		"empty ticket":      {"GET", px.URL + "/" + lfsTestHost + object + "?" + ticketParam},
		"list of locks too": {"GET", ticket(c, "/o/r.git/info/lfs/locks", "")},
	} {
		if resp, body := do(q[0], q[1], ""); resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "missing or wrong access token") {
			t.Errorf("%s: %d %s", name, resp.StatusCode, body)
		}
	}
	if resp, _ := do("GET", good, "wrong"); resp.StatusCode != http.StatusForbidden {
		t.Errorf("a ticket beside a wrong token: %d", resp.StatusCode)
	}
	if len(seen) != 0 {
		t.Fatalf("the git host saw %q", seen)
	}

	// Without the local token the caller may be sent on to a storage host;
	// with it, never.
	to = "https://storage.example.net/b/x?X-Amz-Signature=a%2Fb#part"
	if resp, _ := do("GET", good, ""); resp.StatusCode != 302 || resp.Header.Get("Location") != strings.TrimSuffix(to, "#part") {
		t.Errorf("%d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	if resp, body := do("GET", good, cfg.store.local()); resp.StatusCode != 403 || resp.Header.Get("Location") != "" || !strings.Contains(body, "storage.example.net") {
		t.Errorf("%d to %q %s", resp.StatusCode, resp.Header.Get("Location"), body)
	}
	// On the same host the next address gets its own ticket.
	to = "/new/r.git/info/lfs/objects/" + lfsTestOID
	resp, _ := do("GET", good, "")
	if got := plainLink(t, px, resp.Header.Get("Location")); resp.StatusCode != 302 || got != px.URL+"/"+lfsTestHost+to {
		t.Errorf("%d to %q", resp.StatusCode, got)
	}
	next := resp.Header.Get("Location")
	to = ""
	if resp, body := do("GET", next, ""); resp.StatusCode != 200 || body != "hello" {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
	to = "/o/r.git/info/refs?service=git-upload-pack"
	if resp, body := do("GET", good, ""); resp.StatusCode != 403 || !strings.Contains(body, "not a git address") {
		t.Errorf("%d %s", resp.StatusCode, body)
	}
}

// Real git and a git host that redirects: a renamed repository is cloned
// through the vault; a redirect to another server is not followed, so that
// server never sees the local token, and git shows where it leads.
func TestGitClientAndRedirects(t *testing.T) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	execPath, err := exec.Command(git, "--exec-path").Output()
	if err != nil {
		t.Skip("git --exec-path failed")
	}
	backend := filepath.Join(strings.TrimSpace(string(execPath)), "git-http-backend")
	if _, err := os.Stat(backend); err != nil {
		t.Skip("git http-backend is not installed")
	}
	var mu sync.Mutex
	var elsewhere []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		elsewhere = append(elsewhere, r.URL.Path+" "+r.Header.Get("X-CV-Token"))
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(other.Close)

	root := t.TempDir()
	cgiHandler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/old/"); ok {
			http.Redirect(w, r, "https://"+lfsTestHost+"/o/"+rest+"?"+r.URL.RawQuery, http.StatusMovedPermanently)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/away/") {
			http.Redirect(w, r, other.URL+r.URL.RequestURI(), http.StatusFound)
			return
		}
		cgiHandler.ServeHTTP(w, r)
	}, pushDenied, lfsTestHost)

	c := newGitClient(t, git, cfg, px.URL)
	if err := os.WriteFile(filepath.Join(c.work, "a.txt"), []byte("one\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("add", ".")
	c.ok("commit", "-q", "-m", "first")
	c.ok("clone", "-q", "--bare", ".", filepath.Join(root, "o", "r.git"))

	clone := filepath.Join(t.TempDir(), "c")
	c.ok("clone", "-q", "https://"+lfsTestHost+"/old/r.git", clone)
	if got, err := os.ReadFile(filepath.Join(clone, "a.txt")); err != nil || string(got) != "one\n" {
		t.Fatalf("the clone has %q (err %v)", got, err)
	}

	out, err := c.run("ls-remote", "https://"+lfsTestHost+"/away/r.git")
	if err == nil {
		t.Fatalf("a redirect to another host went through: %s", out)
	}
	if want := "sent this request on to " + strings.TrimPrefix(other.URL, "http://"); !strings.Contains(out, want) {
		t.Fatalf("git does not say where the redirect leads:\n%s", out)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(elsewhere) != 0 {
		t.Fatalf("the other server saw %q", elsewhere)
	}
}

// Real git-lfs and a git host that keeps its objects on a storage host,
// behind a redirect: the file arrives, and the storage host sees neither
// the vault's token nor the local one.
func TestGitLFSClientAndAStorageHost(t *testing.T) {
	stored := []byte("stored on a storage host\n")
	sum := sha256.Sum256(stored)
	oid := hex.EncodeToString(sum[:])
	var mu sync.Mutex
	var asked []http.Header
	storage := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		h := r.Header.Clone()
		h.Set("Asked-For", r.URL.RequestURI())
		asked = append(asked, h)
		_, _ = w.Write(stored)
	}))
	t.Cleanup(storage.Close)
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		repo := "https://" + lfsTestHost + "/o/r.git/"
		switch {
		case strings.HasSuffix(r.URL.Path, "/objects/batch"):
			lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{"oid": oid, "size": len(stored), "actions": map[string]any{
				"download": map[string]any{"href": repo + "gitlab-lfs/objects/" + oid, "header": map[string]string{"Authorization": r.Header.Get("Authorization")}},
			}}}})
		case strings.Contains(r.URL.Path, "/gitlab-lfs/objects/"):
			if r.Header.Get("Authorization") != lfsTestAuth || r.URL.RawQuery != "" {
				t.Errorf("the git host got %q with %q", r.URL.RawQuery, r.Header.Get("Authorization"))
			}
			http.Redirect(w, r, storage.URL+"/bucket/"+oid+"?sig=1", http.StatusFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}, pushDenied, lfsTestHost)
	c := newLFSClient(t, cfg, px.URL)
	// A proxy set for the person's other traffic is not used for loopback.
	c.env = append(c.env, "GIT_TRACE=1", "GIT_CURL_VERBOSE=1", "HTTP_PROXY=http://127.0.0.1:1")
	c.commitPointer(stored)
	_ = os.Remove(filepath.Join(c.work, "a.bin"))
	c.ok("checkout", "-f", "main")
	if got, err := os.ReadFile(filepath.Join(c.work, "a.bin")); err != nil || string(got) != string(stored) {
		t.Fatalf("a.bin is %q (err %v)", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(asked) != 1 || asked[0].Get("Asked-For") != "/bucket/"+oid+"?sig=1" {
		t.Fatalf("the storage host was asked %v", asked)
	}
	for k, vs := range asked[0] {
		for _, v := range vs {
			if strings.EqualFold(k, "X-CV-Token") || strings.EqualFold(k, "Authorization") || strings.Contains(v, cfg.store.local()) || strings.Contains(v, ticketParam) {
				t.Errorf("the storage host got %s: %s", k, v)
			}
		}
	}
}

// Azure DevOps has two names on one row, and the vault uses one token
// for both. A redirect from one to the other comes back through the
// channel under the new name; a name of another row, or of no row, is
// another host as before.
func TestRedirectToAnotherNameOfTheSameRow(t *testing.T) {
	const refs = "info/refs?service=git-upload-pack"
	object := "info/lfs/objects/" + lfsTestOID
	var mu sync.Mutex
	var seen []string
	to := ""
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Host+r.URL.Path+" "+r.Header.Get("Authorization"))
		if to != "" {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "hello")
	}, pushDenied, "github.com", "wild.example.com", "*.example.org")
	hosts, _ := cfg.store.snapshot()
	azure := defaultHosts([]string{"dev.azure.com", "*.visualstudio.com"})
	// A row of its own for one name the wildcard also covers.
	own, _ := hostFromPattern("own.visualstudio.com")
	own.ID = "own"
	if err := cfg.store.setHosts(append(append(hosts, azure...), own)); err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"azure-devops", "own"} {
		if err := cfg.store.pasteToken(id, lfsTestToken); err != nil {
			t.Fatal(err)
		}
	}
	local := cfg.store.local()
	get := func(at, target, token string) (*http.Response, string) {
		t.Helper()
		to = target
		req, _ := http.NewRequest("GET", at, nil)
		if token != "" {
			req.Header.Set("X-CV-Token", token)
		}
		return noFollow(t, req)
	}
	for _, tc := range []struct{ name, from, to, want string }{
		{"old name to new", "/acme.visualstudio.com/p/_git/r/", "https://dev.azure.com/acme/p/_git/r/" + refs, "/dev.azure.com/acme/p/_git/r/" + refs},
		{"new name to old", "/dev.azure.com/acme/p/_git/r/", "https://acme.visualstudio.com/p/_git/r/" + refs, "/acme.visualstudio.com/p/_git/r/" + refs},
		{"in capitals, with the port", "/dev.azure.com/acme/p/_git/r/", "https://ACME.VisualStudio.com:443/p/_git/r/" + refs, "/acme.visualstudio.com/p/_git/r/" + refs},
		{"one wildcard name to another", "/a.example.org/o/r.git/", "https://b.example.org/o/r.git/" + refs, "/b.example.org/o/r.git/" + refs},
		{"not a git address there", "/acme.visualstudio.com/p/_git/r/", "https://dev.azure.com/acme/_signin", "not a git address"},
		{"a name with a row of its own", "/dev.azure.com/acme/p/_git/r/", "https://own.visualstudio.com/p/_git/r/" + refs, "sent this request on to own.visualstudio.com, "},
		{"from the name with a row of its own", "/own.visualstudio.com/p/_git/r/", "https://dev.azure.com/acme/p/_git/r/" + refs, "sent this request on to dev.azure.com, "},
		{"another row", "/dev.azure.com/acme/p/_git/r/", "https://github.com/acme/r.git/" + refs, "sent this request on to github.com, "},
		{"to this row from another", "/github.com/acme/r.git/", "https://dev.azure.com/acme/p/_git/r/" + refs, "sent this request on to dev.azure.com, "},
		{"an unknown host", "/dev.azure.com/acme/p/_git/r/", "https://azure.example.net/acme/p/_git/r/" + refs, "sent this request on to azure.example.net, "},
		{"two labels under the wildcard", "/dev.azure.com/acme/p/_git/r/", "https://a.b.visualstudio.com/p/_git/r/" + refs, "sent this request on to a.b.visualstudio.com, "},
		{"another port", "/dev.azure.com/acme/p/_git/r/", "https://acme.visualstudio.com:8443/p/_git/r/" + refs, "sent this request on to acme.visualstudio.com:8443, "},
	} {
		resp, body := get(px.URL+tc.from+refs, tc.to, local)
		if strings.HasPrefix(tc.want, "/") {
			if resp.StatusCode != 302 || resp.Header.Get("Location") != px.URL+tc.want {
				t.Errorf("%s: %d to %q %s", tc.name, resp.StatusCode, resp.Header.Get("Location"), body)
				continue
			}
			// The new address is served, and for the new name.
			seen = nil
			if resp, body := get(resp.Header.Get("Location"), "", local); resp.StatusCode != 200 || body != "hello" {
				t.Errorf("%s, followed: %d %s", tc.name, resp.StatusCode, body)
			}
			host, _, _ := strings.Cut(strings.TrimPrefix(tc.want, "/"), "/")
			if len(seen) != 1 || !strings.HasPrefix(seen[0], host+"/") || !strings.HasSuffix(seen[0], " "+lfsTestAuth) {
				t.Errorf("%s, followed: the git host saw %q", tc.name, seen)
			}
			continue
		}
		if resp.StatusCode != 403 || resp.Header.Get("Location") != "" || !strings.Contains(body, tc.want) {
			t.Errorf("%s: %d to %q %s", tc.name, resp.StatusCode, resp.Header.Get("Location"), body)
		}
	}

	// A download that came with a ticket gets a ticket for the new name,
	// and it works there and nowhere else.
	c := channel{addr: strings.TrimPrefix(px.URL, "http://"), host: "acme.visualstudio.com", local: local, now: time.Now()}
	first := c.ticketLink(&url.URL{Path: "/p/_git/r/" + object})
	resp, body := get(first, "https://dev.azure.com/acme/p/_git/r/"+object, "")
	next := resp.Header.Get("Location")
	if resp.StatusCode != 302 || plainLink(t, px, next) != px.URL+"/dev.azure.com/acme/p/_git/r/"+object {
		t.Fatalf("%d to %q %s", resp.StatusCode, next, body)
	}
	seen = nil
	if resp, body := get(next, "", ""); resp.StatusCode != 200 || body != "hello" {
		t.Errorf("the new ticket: %d %s", resp.StatusCode, body)
	}
	if len(seen) != 1 || !strings.HasPrefix(seen[0], "dev.azure.com/acme/p/_git/r/") {
		t.Errorf("the git host saw %q", seen)
	}
	if resp, _ := get(strings.Replace(next, "/dev.azure.com/acme/", "/acme.visualstudio.com/", 1), "", ""); resp.StatusCode != 403 {
		t.Errorf("the new ticket under the old name: %d", resp.StatusCode)
	}
}

// A request for an address the git host named in a batch answer may be
// sent on to another such address of the same host: the new one gets a
// ticket for the same method that ends at the same time. A redirect to
// another host is followed only by a download without the local token.
func TestRedirectOfALinkOfAnotherShape(t *testing.T) {
	to := ""
	var seen []string
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.RequestURI())
		if to != "" && !strings.HasSuffix(r.URL.Path, "/moved") {
			w.Header().Set("Location", to)
			w.WriteHeader(http.StatusTemporaryRedirect)
			return
		}
		_, _ = io.WriteString(w, "hello")
	}, pushAllow, lfsTestHost)
	local := cfg.store.local()
	c := channel{addr: strings.TrimPrefix(px.URL, "http://"), host: lfsTestHost, local: local, now: time.Now()}
	end := time.Now().Add(10 * time.Minute)
	u := &url.URL{Path: "/storage/lfs/3/objects/" + lfsTestOID}
	download, upload := c.signedLink(u, "GET", end, true), c.signedLink(u, "PUT", end, false)
	do := func(method, link, token string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, link, strings.NewReader("x"))
		if token != "" {
			req.Header.Set("X-CV-Token", token)
		}
		return noFollow(t, req)
	}
	until := "=" + strconv.FormatInt(end.Unix(), 10) + "."

	to = "/storage/lfs/3/moved?a=1"
	for _, q := range []struct{ method, link, token, at string }{
		{"GET", download, "", strings.Replace(px.URL, "127.0.0.1", ticketHost, 1)},
		{"PUT", upload, local, px.URL},
	} {
		resp, body := do(q.method, q.link, q.token)
		next := resp.Header.Get("Location")
		if resp.StatusCode != 307 || !strings.HasPrefix(next, q.at+"/"+lfsTestHost+to+"&"+ticketParam) || !strings.Contains(next, until) {
			t.Fatalf("%s: %d to %q %s", q.method, resp.StatusCode, next, body)
		}
		seen = nil
		if resp, body := do(q.method, next, q.token); resp.StatusCode != 200 || body != "hello" {
			t.Errorf("%s, followed: %d %s", q.method, resp.StatusCode, body)
		}
		if want := q.method + " " + to; len(seen) != 1 || seen[0] != want {
			t.Errorf("the git host saw %q, want %q", seen, want)
		}
		if resp, _ := do(map[string]string{"GET": "PUT", "PUT": "GET"}[q.method], next, local); resp.StatusCode != 403 {
			t.Errorf("%s, followed with another method: %d", q.method, resp.StatusCode)
		}
	}

	for name, target := range map[string]string{
		"dots":          "/storage/%2e%2e/other.example.invalid/x",
		"encoded slash": "/storage%2Fx",
		"backslash":     `/storage\..\x`,
	} {
		to = target
		if resp, body := do("PUT", upload, local); resp.StatusCode != 403 || resp.Header.Get("Location") != "" || !strings.Contains(body, "not a git address") {
			t.Errorf("%s: %d to %q %s", name, resp.StatusCode, resp.Header.Get("Location"), body)
		}
	}

	to = "https://storage.example.net/b/x?sig=1"
	if resp, _ := do("GET", download, ""); resp.StatusCode != 307 || resp.Header.Get("Location") != to {
		t.Errorf("download to a storage host: %d to %q", resp.StatusCode, resp.Header.Get("Location"))
	}
	for _, q := range [][2]string{{"GET", strings.Replace(download, ticketHost, "127.0.0.1", 1)}, {"PUT", upload}} {
		if resp, body := do(q[0], q[1], local); resp.StatusCode != 403 || resp.Header.Get("Location") != "" || !strings.Contains(body, "storage.example.net") {
			t.Errorf("%s with the local token to a storage host: %d to %q %s", q[0], resp.StatusCode, resp.Header.Get("Location"), body)
		}
	}
}
