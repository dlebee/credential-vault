package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/textproto"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// tokenRunner answers `gh auth token` with a fixed token, or fails.
type tokenRunner struct{ token string }

func (r tokenRunner) Run(_ context.Context, req RunRequest) (RunResult, error) {
	if strings.Join(req.Args, " ") == "auth token --hostname github.com" && r.token != "" {
		return RunResult{Stdout: []byte(r.token + "\n")}, nil
	}
	return RunResult{ExitCode: 1, Stderr: []byte("no oauth token")}, nil
}

type seen struct {
	mu   sync.Mutex
	reqs []*http.Request
}

func (s *seen) add(r *http.Request) {
	s.mu.Lock()
	s.reqs = append(s.reqs, r.Clone(context.Background()))
	s.mu.Unlock()
}

// proxyFixture runs the api proxy on a unix socket with a fake GitHub
// behind it (every host dials the fake), and returns a client that talks
// to the socket the way gh's http_unix_socket does.
func proxyFixture(t *testing.T, token string) (*http.Client, *seen) {
	t.Helper()
	return proxyFixtureWith(t, tokenRunner{token: token}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "session=x")
		w.Header().Set("X-OAuth-Scopes", "repo")
		_ = json.NewEncoder(w).Encode(map[string]string{"login": "octo-example", "path": r.URL.Path})
	})
}

// proxyFixtureWith is proxyFixture with the vault's gh and the fake
// GitHub's answer given by the test.
func proxyFixtureWith(t *testing.T, runner Runner, github http.HandlerFunc) (*http.Client, *seen) {
	t.Helper()
	on := newMacSwitch(filepath.Join(t.TempDir(), "c"))
	if err := on.set(true); err != nil {
		t.Fatal(err)
	}
	return proxyFixtureSwitch(t, runner, on, github)
}

// proxyFixtureSwitch is proxyFixtureWith with the "gh in Terminal" switch
// given by the test.
func proxyFixtureSwitch(t *testing.T, runner Runner, mac *macSwitch, github http.HandlerFunc) (*http.Client, *seen) {
	t.Helper()
	got := &seen{}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got.add(r)
		github(w, r)
	}))
	t.Cleanup(upstream.Close)
	addr := upstream.Listener.Addr().String()
	tr := &http.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return tls.Dial(network, addr, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // test server
		},
	}
	d := &daemon{cfg: config{Vault: "prod", Runner: runner, HTTP: &http.Client{Transport: tr}}, mac: mac}
	sock := filepath.Join(t.TempDir(), "api.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = serveAPI(ctx, ln, d); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	client := &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "unix", sock)
		},
	}}
	return client, got
}

func get(t *testing.T, c *http.Client, url, auth string) (*http.Response, string) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, url, nil)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	req.Header.Set("Cookie", "mac=1")
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// gh sends a placeholder token from the exported hosts.yml; GitHub must
// see only the vault's token, never the placeholder or the Mac's cookie.
func TestAPIProxySwapsToken(t *testing.T) {
	const vaultToken = "gho_vaultTokenForTestsOnly000000000"
	c, got := proxyFixture(t, vaultToken)
	resp, body := get(t, c, "http://api.github.com/user", "token cv-vault-placeholder")
	if resp.StatusCode != 200 || !strings.Contains(body, "octo-example") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if resp.Header.Get("Set-Cookie") != "" {
		t.Fatal("GitHub's cookie reached the Mac")
	}
	if resp.Header.Get("X-OAuth-Scopes") != "repo" {
		t.Fatal("scopes header lost (gh auth status reads it)")
	}
	if strings.Contains(body, vaultToken) {
		t.Fatal("token in the response")
	}
	got.mu.Lock()
	defer got.mu.Unlock()
	if len(got.reqs) != 1 {
		t.Fatalf("upstream saw %d requests", len(got.reqs))
	}
	r := got.reqs[0]
	if r.Header.Get("Authorization") != "token "+vaultToken {
		t.Fatal("upstream did not get the vault's token")
	}
	if r.Header.Get("Cookie") != "" || strings.Contains(r.Header.Get("Authorization"), "placeholder") {
		t.Fatal("the Mac's credentials reached GitHub")
	}
	if r.Host != "api.github.com" || r.URL.Path != "/user" {
		t.Fatalf("upstream host %q path %q", r.Host, r.URL.Path)
	}
}

func TestAPIProxyRefusesOtherHosts(t *testing.T) {
	c, got := proxyFixture(t, "gho_x")
	resp, body := get(t, c, "http://example.com/steal", "token cv-vault-placeholder")
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "not a GitHub host") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if len(got.reqs) != 0 {
		t.Fatal("a refused host was forwarded")
	}
}

func TestAPIProxySignedOut(t *testing.T) {
	c, _ := proxyFixture(t, "")
	resp, body := get(t, c, "http://api.github.com/user", "")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(body, "not signed in to GitHub in vault prod") {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
}

// countingRunner is the vault's gh, counting how often it is asked.
type countingRunner struct {
	tokenRunner
	asked *atomic.Int32
}

func (r countingRunner) Run(ctx context.Context, req RunRequest) (RunResult, error) {
	r.asked.Add(1)
	return r.tokenRunner.Run(ctx, req)
}

func send(t *testing.T, c *http.Client, method, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp, string(body)
}

// A method GitHub's API does not use is refused before the vault's gh is
// asked for the token, and nothing is sent to GitHub.
func TestAPIProxyMethods(t *testing.T) {
	asked := &atomic.Int32{}
	c, got := proxyFixtureWith(t, countingRunner{tokenRunner{token: "gho_vaultTokenForTestsOnly000000000"}, asked}, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "{}")
	})
	for _, method := range []string{"TRACE", "CONNECT", "OPTIONS", "PROPFIND", "get"} {
		resp, body := send(t, c, method, "http://api.github.com/user")
		if resp.StatusCode != http.StatusMethodNotAllowed || !strings.Contains(body, "vault: method not allowed") {
			t.Errorf("%s: status %d body %s", method, resp.StatusCode, body)
		}
	}
	if n := asked.Load(); n != 0 {
		t.Errorf("the token was read %d times for refused methods", n)
	}
	if len(got.reqs) != 0 {
		t.Error("a refused method was forwarded")
	}
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"} {
		if resp, _ := send(t, c, method, "http://api.github.com/user"); resp.StatusCode != 200 {
			t.Errorf("%s: status %d", method, resp.StatusCode)
		}
	}
}

// An answer that holds the token the proxy added does not reach the Mac,
// in a header or in a small body of text.
func TestAPIProxyTokenInAnswer(t *testing.T) {
	const vaultToken = "gho_vaultTokenForTestsOnly000000000"
	c, _ := proxyFixtureWith(t, tokenRunner{token: vaultToken}, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		switch r.URL.Path {
		case "/header":
			w.Header().Set("X-Echo", auth)
			_, _ = io.WriteString(w, `{"ok":true}`)
		case "/json":
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			_ = json.NewEncoder(w).Encode(map[string]string{"sent": strings.TrimPrefix(auth, "token ")})
		case "/text":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "you sent "+auth)
		case "/trailer":
			w.Header().Set("Trailer", "X-Echo, X-Fine")
			_, _ = io.WriteString(w, "body")
			w.Header().Set("X-Echo", auth)
			w.Header().Set("X-Fine", "kept")
		case "/other":
			// Another token than the one the proxy added is GitHub's answer to give.
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"token":"ghs_madeForTheCaller"}`)
		}
	})
	for _, path := range []string{"/header", "/json", "/text"} {
		resp, body := send(t, c, "GET", "http://api.github.com"+path)
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "the answer from api.github.com contains the vault's token") {
			t.Errorf("%s: status %d body %s", path, resp.StatusCode, body)
		}
		if strings.Contains(body, vaultToken) || strings.Contains(resp.Header.Get("X-Echo"), vaultToken) {
			t.Errorf("%s: the token reached the Mac", path)
		}
	}
	resp, body := send(t, c, "GET", "http://api.github.com/trailer")
	if resp.StatusCode != 200 || body != "body" || resp.Trailer.Get("X-Echo") != "" || resp.Trailer.Get("X-Fine") != "kept" {
		t.Errorf("trailer: status %d body %q trailers %v", resp.StatusCode, body, resp.Trailer)
	}
	if resp, body := send(t, c, "POST", "http://api.github.com/other"); resp.StatusCode != 200 || !strings.Contains(body, "ghs_madeForTheCaller") {
		t.Errorf("another token: status %d body %s", resp.StatusCode, body)
	}
}

// Large answers and answers of unknown length are not held back: the
// first bytes reach the Mac while GitHub is still sending.
func TestAPIProxyStreams(t *testing.T) {
	const size = 1 << 20
	next := make(chan struct{})
	c, _ := proxyFixtureWith(t, tokenRunner{token: "gho_vaultTokenForTestsOnly000000000"}, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/large" {
			w.Header().Set("Content-Length", strconv.Itoa(size))
		}
		_, _ = io.WriteString(w, "first\n")
		w.(http.Flusher).Flush()
		select {
		case <-next:
		case <-r.Context().Done():
			return
		}
		_, _ = w.Write(bytes.Repeat([]byte("x"), size-len("first\n")))
	})
	for _, path := range []string{"/large", "/stream"} {
		resp, err := c.Get("http://api.github.com" + path)
		if err != nil {
			t.Fatal(err)
		}
		br := bufio.NewReader(resp.Body)
		if line, err := br.ReadString('\n'); err != nil || line != "first\n" {
			t.Fatalf("%s: first line %q %v", path, line, err)
		}
		select {
		case next <- struct{}{}: // GitHub was still waiting: the line came before the rest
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

// A token in an answer's body, however it comes, does not reach the Mac.
func TestAPIProxyTokenInBody(t *testing.T) {
	const vaultToken = "gho_vaultTokenForTestsOnly000000000"
	c, _ := proxyFixtureWith(t, tokenRunner{token: vaultToken}, echoUpstream("", func(r *http.Request) string {
		return strings.TrimPrefix(r.Header.Get("Authorization"), "token ")
	}))
	echoCases(t, vaultToken, func(path string, change func(*http.Request)) (*http.Response, error) {
		req, _ := http.NewRequest("GET", "http://api.github.com"+path, nil)
		if change != nil {
			change(req)
		}
		return c.Do(req)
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
	const tok = "gho_vaultTokenForTestsOnly000000000"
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
		prefix := []string{"gho_", ""}[i%2]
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
