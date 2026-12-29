package main

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	mathrand "math/rand/v2"
	"net/http"
	"net/http/cgi"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"testing/iotest"
	"time"
)

// gzipUpstream makes a stand-in git host compress every answer the
// request allows, as nginx and Apache in front of a git server do.
func gzipUpstream(used *atomic.Int32, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			h(w, r)
			return
		}
		used.Add(1)
		w.Header().Set("Content-Encoding", "gzip")
		gz := gzip.NewWriter(w)
		h(&gzipWriter{ResponseWriter: w, gz: gz}, r)
		_ = gz.Close()
	}
}

type gzipWriter struct {
	http.ResponseWriter
	gz *gzip.Writer
}

func (g *gzipWriter) Write(p []byte) (int, error) { return g.gz.Write(p) }

func (g *gzipWriter) Flush() {
	_ = g.gz.Flush()
	if f, ok := g.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// chunks is a body that arrives in the given pieces.
type chunks struct {
	parts  [][]byte
	closed bool
}

func (c *chunks) Read(p []byte) (int, error) {
	if len(c.parts) == 0 {
		return 0, io.EOF
	}
	n := copy(p, c.parts[0])
	if c.parts[0] = c.parts[0][n:]; len(c.parts[0]) == 0 {
		c.parts = c.parts[1:]
	}
	return n, nil
}

func (c *chunks) Close() error { c.closed = true; return nil }

func testSent() *sent {
	return newSent(lfsTestHost, "x-access-token", lfsTestToken, lfsTestAuth)
}

// scan reads all of a scanned body in small reads, as a slow client does.
func scan(c *sent, parts ...[]byte) (out []byte, err error, closed bool) {
	src := &chunks{parts: parts}
	s := &scanBody{src: src, c: c, buf: make([]byte, 32<<10)}
	p := make([]byte, 7)
	for {
		n, e := s.Read(p)
		out = append(out, p[:n]...)
		if e != nil {
			return out, e, src.closed
		}
	}
}

// The token is found wherever it is cut between two reads, in each of its
// forms, and none of it is passed on once it is whole.
func TestScanFindsATokenSplitAcrossReads(t *testing.T) {
	c := testSent()
	before, after := bytes.Repeat([]byte("PACK"), 100), []byte("the rest")
	for _, secret := range c.secrets {
		for cut := 0; cut <= len(secret); cut++ {
			one := append(append([]byte{}, before...), secret[:cut]...)
			two := append([]byte(secret[cut:]), after...)
			out, err, closed := scan(c, one, two)
			if !errors.Is(err, errTokenInAnswer) || !closed {
				t.Fatalf("%q cut at %d: err %v, upstream closed %v", secret, cut, err, closed)
			}
			if !bytes.HasPrefix(before, out) {
				t.Fatalf("%q cut at %d: passed on %q", secret, cut, out[min(len(out), len(before)):])
			}
		}
		// One byte at a time.
		var parts [][]byte
		for _, b := range []byte(string(before) + secret) {
			parts = append(parts, []byte{b})
		}
		if out, err, _ := scan(c, parts...); !errors.Is(err, errTokenInAnswer) || !bytes.HasPrefix(before, out) {
			t.Fatalf("%q byte by byte: err %v, passed on %d bytes", secret, err, len(out))
		}
	}
}

// A token that is the very last bytes of the body is found too.
func TestScanFindsATokenAtTheEnd(t *testing.T) {
	c := testSent()
	for _, secret := range c.secrets {
		for _, parts := range [][][]byte{
			{[]byte("0008NAK\n" + secret)},
			{[]byte("0008NAK\n"), []byte(secret)},
			{[]byte(secret)},
			{[]byte(secret[:len(secret)-1]), []byte(secret[len(secret)-1:])},
		} {
			out, err, closed := scan(c, parts...)
			if !errors.Is(err, errTokenInAnswer) || !closed || strings.Contains(string(out), secret[:8]) {
				t.Fatalf("%q in %d parts: err %v, closed %v, passed on %q", secret, len(parts), err, closed, out)
			}
		}
	}
}

// An honest body arrives byte for byte however it is cut, also when it
// holds part of the token, and the scan keeps no more than its window.
func TestScanPassesHonestBodies(t *testing.T) {
	c := testSent()
	data := make([]byte, 300<<10)
	_, _ = rand.Read(data)
	data = append(data, lfsTestToken[:len(lfsTestToken)-1]...)
	data = append(data, lfsTestAuth[:len(lfsTestAuth)-4]...)
	for _, size := range []int{1 << 20, 32 << 10, 4099, 61, 1} {
		if size == 1 {
			data = data[len(data)-2000:]
		}
		var parts [][]byte
		for i := 0; i < len(data); i += size {
			parts = append(parts, append([]byte{}, data[i:min(len(data), i+size)]...))
		}
		src := &chunks{parts: parts}
		s := &scanBody{src: src, c: c, buf: make([]byte, 32<<10)}
		out, err := io.ReadAll(s)
		if err != nil || !bytes.Equal(out, data) {
			t.Fatalf("pieces of %d: err %v, %d bytes of %d", size, err, len(out), len(data))
		}
		if cap(s.win) > 4*len(s.buf) {
			t.Fatalf("pieces of %d: the scan kept %d bytes", size, cap(s.win))
		}
	}
	if out, err, _ := scan(c); err != io.EOF || len(out) != 0 {
		t.Fatalf("empty body: %q %v", out, err)
	}
}

// Through the proxy: an answer of any content type that holds the token
// after its start is cut off. The caller gets a broken answer, not a
// complete one, and not the token.
func TestStreamedAnswerWithTheTokenIsCutOff(t *testing.T) {
	filler := strings.Repeat("0123456789abcdef", 16<<10) // 256 KiB
	for _, tc := range []struct{ name, ctype, method, path string }{
		{"pack", "application/x-git-upload-pack-result", "POST", "git-upload-pack"},
		{"object", "application/octet-stream", "GET", "info/lfs/objects/" + lfsTestOID},
		{"advertisement", "application/x-git-upload-pack-advertisement", "GET", "info/refs?service=git-upload-pack"},
		{"long text", "text/plain", "GET", "info/lfs/locks"},
		{"no content type", "", "GET", "gitlab-lfs/objects/" + lfsTestOID},
	} {
		for _, where := range []string{"last bytes", "split over two writes", "middle"} {
			t.Run(tc.name+"/"+where, func(t *testing.T) {
				cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
					if tc.ctype == "" {
						w.Header()["Content-Type"] = nil
					} else {
						w.Header().Set("Content-Type", tc.ctype)
					}
					auth := r.Header.Get("Authorization")
					_, _ = io.WriteString(w, filler)
					w.(http.Flusher).Flush()
					switch where {
					case "last bytes":
						_, _ = io.WriteString(w, auth)
					case "split over two writes":
						_, _ = io.WriteString(w, auth[:20])
						w.(http.Flusher).Flush()
						time.Sleep(20 * time.Millisecond)
						_, _ = io.WriteString(w, auth[20:])
					default:
						_, _ = io.WriteString(w, auth+filler)
					}
				}, pushAllow, lfsTestHost)
				req, _ := http.NewRequest(tc.method, px.URL+answerRepo+tc.path, nil)
				req.Header.Set("X-CV-Token", cfg.store.local())
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if err == nil {
					t.Fatalf("the answer ended cleanly after %d bytes", len(body))
				}
				noVaultToken(t, string(body))
				if !strings.HasPrefix(filler, string(body)) {
					t.Fatalf("bytes after the token were passed on (%d bytes)", len(body))
				}
			})
		}
	}
}

// The proxy asks the git host for gzip itself and reads the plain bytes:
// a compressed answer that holds the token is stopped like any other, and
// honest compressed answers reach the caller uncompressed and whole.
func TestCompressedAnswersAreRead(t *testing.T) {
	var used atomic.Int32
	var asked atomic.Value
	big := strings.Repeat("pack data ", 100<<10)
	cfg, px := lfsProxy(t, gzipUpstream(&used, func(w http.ResponseWriter, r *http.Request) {
		asked.Store(r.Header.Get("Accept-Encoding"))
		auth := r.Header.Get("Authorization")
		switch {
		case strings.HasSuffix(r.URL.Path, "/info/lfs/locks"):
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, "<pre>Authorization: "+auth+"</pre>")
		case strings.HasSuffix(r.URL.Path, "/git-upload-pack"):
			w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
			_, _ = io.WriteString(w, big+auth)
		default:
			w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
			_, _ = io.WriteString(w, big)
		}
	}), pushAllow, lfsTestHost)
	do := func(method, path string) (*http.Response, string, error) {
		req, _ := http.NewRequest(method, px.URL+answerRepo+path, nil)
		req.Header.Set("X-CV-Token", cfg.store.local())
		// What git sends.
		req.Header.Set("Accept-Encoding", "deflate, gzip")
		resp, err := http.DefaultTransport.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return resp, string(b), err
	}
	resp, body, err := do("GET", "info/lfs/locks")
	if err != nil {
		t.Fatal(err)
	}
	refusedAnswer(t, resp, body)
	if asked.Load() != "gzip" {
		t.Fatalf("the git host was asked for %q", asked.Load())
	}

	resp, body, err = do("POST", "git-upload-pack")
	if err == nil {
		t.Fatalf("a compressed pack answer with the token ended cleanly (%d bytes)", len(body))
	}
	noVaultToken(t, body)

	resp, body, err = do("GET", "info/refs?service=git-upload-pack")
	if err != nil || resp.StatusCode != 200 || body != big || resp.Header.Get("Content-Encoding") != "" {
		t.Fatalf("status %d, %d bytes of %d, encoding %q, err %v", resp.StatusCode, len(body), len(big), resp.Header.Get("Content-Encoding"), err)
	}
	if used.Load() != 3 {
		t.Fatalf("%d answers were compressed, want 3", used.Load())
	}
}

// An answer in an encoding the proxy did not ask for cannot be searched,
// so it is refused.
func TestUnreadEncodingIsRefused(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "br")
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(w, "not readable")
	}, pushAllow, lfsTestHost)
	resp, body := lfsDo(t, cfg, http.MethodPost, px.URL+answerRepo+"git-upload-pack", "")
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "is compressed in a way the vault cannot read") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
}

// A pack of several megabytes is passed on while it arrives: the caller
// has the first part, but for the few characters that may wait at its end,
// before the git host sends the last, and gets every byte.
func TestLargeAnswerStreamsWhileItArrives(t *testing.T) {
	part := make([]byte, 1<<20)
	_, _ = rand.Read(part)
	const parts = 6
	release := make(chan struct{})
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		for i := 0; i < parts; i++ {
			if i == parts-1 {
				<-release
			}
			_, _ = w.Write(part)
			w.(http.Flusher).Flush()
		}
	}, pushAllow, lfsTestHost)
	req, _ := http.NewRequest(http.MethodPost, px.URL+answerRepo+"git-upload-pack", nil)
	req.Header.Set("X-CV-Token", cfg.store.local())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	sum := sha256.New()
	// All but the last part arrives while the git host is still waiting
	// to send the last part. Its last characters may wait for more.
	early := (parts-1)*len(part) - len(lfsTestAuth)
	got := make(chan error, 1)
	go func() {
		_, err := io.CopyN(sum, resp.Body, int64(early))
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(20 * time.Second):
		close(release)
		t.Fatal("nothing was passed on before the git host finished")
	}
	close(release)
	n, err := io.Copy(sum, resp.Body)
	if err != nil || int(n) != parts*len(part)-early {
		t.Fatalf("rest: %d bytes, err %v", n, err)
	}
	want := sha256.New()
	for i := 0; i < parts; i++ {
		want.Write(part)
	}
	if !bytes.Equal(sum.Sum(nil), want.Sum(nil)) {
		t.Fatal("the answer was changed on the way")
	}
}

// A token too short to search for as it is (fewer than minTokenScan
// characters) does not break honest answers that happen to hold those
// characters; its Authorization value and base64 form are still stopped.
func TestVeryShortTokenDoesNotBreakAnswers(t *testing.T) {
	const short = "abc"
	body := strings.Repeat("abcabc pack data ", 1000)
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/info/lfs/locks") {
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "you sent "+r.Header.Get("Authorization"))
			return
		}
		w.Header().Set("X-Request-Id", "abcabc")
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(w, body)
	}, pushAllow, lfsTestHost)
	hosts, _ := cfg.store.snapshot()
	if err := cfg.store.pasteToken(hosts[0].ID, short); err != nil {
		t.Fatal(err)
	}
	resp, got := lfsDo(t, cfg, http.MethodPost, px.URL+answerRepo+"git-upload-pack", "")
	if resp.StatusCode != 200 || got != body {
		t.Fatalf("status %d, %d bytes of %d", resp.StatusCode, len(got), len(body))
	}
	resp, got = lfsDo(t, cfg, http.MethodGet, px.URL+answerRepo+"info/lfs/locks", "")
	if resp.StatusCode != http.StatusBadGateway || strings.Contains(got, "eC1hY2Nlc3MtdG9rZW46YWJj") {
		t.Fatalf("status %d %s", resp.StatusCode, got)
	}
	if c := newSent("h", "u", strings.Repeat("a", minTokenScan), "Basic x"); !c.carries("x " + strings.Repeat("a", minTokenScan)) {
		t.Fatal("a token of the shortest searched length is not searched for")
	}
}

// Real git against a real git server (git http-backend) that compresses
// its answers: clone, fetch and push work through the proxy with only
// the local token.
func TestGitClientWithACompressingHost(t *testing.T) {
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
	root, home, work := t.TempDir(), t.TempDir(), t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"), "GIT_TERMINAL_PROMPT=0",
		"GIT_AUTHOR_NAME=lab", "GIT_AUTHOR_EMAIL=lab@example.invalid", "GIT_COMMITTER_NAME=lab", "GIT_COMMITTER_EMAIL=lab@example.invalid"}
	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Env = dir, env
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		noVaultToken(t, string(out))
		return string(out)
	}
	bare := filepath.Join(root, "o", "r.git")
	run(root, "init", "-q", "--bare", "-b", "main", bare)
	run(bare, "config", "http.receivepack", "true")
	// A first commit made beside the server, with a file that does not
	// compress, so the pack answer is a few megabytes.
	seed := filepath.Join(root, "seed")
	run(root, "init", "-q", "-b", "main", seed)
	blob := make([]byte, 3<<20)
	_, _ = rand.Read(blob)
	if err := os.WriteFile(filepath.Join(seed, "big.bin"), blob, 0o600); err != nil {
		t.Fatal(err)
	}
	run(seed, "add", ".")
	run(seed, "commit", "-q", "-m", "first")
	run(seed, "push", "-q", bare, "main")

	var used, chunked atomic.Int32
	var paths atomic.Value
	paths.Store("")
	cgiHandler := &cgi.Handler{Path: backend, Env: []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1"}}
	cfg, px := lfsProxy(t, gzipUpstream(&used, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != lfsTestAuth || r.Header.Get("X-CV-Token") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		paths.Store(paths.Load().(string) + r.Method + " " + r.URL.Path + "?" + r.URL.RawQuery + "\n")
		// CGI needs a length; git sends a large push in chunks.
		if r.ContentLength < 0 {
			b, _ := io.ReadAll(r.Body)
			r.Body, r.ContentLength, r.TransferEncoding = io.NopCloser(bytes.NewReader(b)), int64(len(b)), nil
			chunked.Add(1)
		}
		cgiHandler.ServeHTTP(w, r)
	}), pushAllow, lfsTestHost)
	global := fmt.Sprintf("[http \"%s/\"]\n\textraHeader = X-CV-Token: %s\n[url \"%s/%s/\"]\n\tinsteadOf = https://%s/\n[credential]\n\thelper =\n", px.URL, cfg.store.local(), px.URL, lfsTestHost, lfsTestHost)
	if err := os.WriteFile(filepath.Join(home, "gitconfig"), []byte(global), 0o600); err != nil {
		t.Fatal(err)
	}

	run(work, "clone", "-q", "https://"+lfsTestHost+"/o/r.git", "c")
	clone := filepath.Join(work, "c")
	if got, err := os.ReadFile(filepath.Join(clone, "big.bin")); err != nil || !bytes.Equal(got, blob) {
		t.Fatalf("the clone's file differs (err %v)", err)
	}

	if err := os.WriteFile(filepath.Join(seed, "second.txt"), []byte("second\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run(seed, "add", ".")
	run(seed, "commit", "-q", "-m", "second")
	run(seed, "push", "-q", bare, "main")
	run(clone, "fetch", "-q", "origin")
	if got, want := run(clone, "rev-parse", "origin/main"), run(seed, "rev-parse", "main"); got != want {
		t.Fatalf("fetch got %s, want %s", got, want)
	}
	run(clone, "merge", "-q", "--ff-only", "origin/main")

	mine := make([]byte, 2<<20)
	_, _ = rand.Read(mine)
	if err := os.WriteFile(filepath.Join(clone, "mine.bin"), mine, 0o600); err != nil {
		t.Fatal(err)
	}
	run(clone, "add", ".")
	run(clone, "commit", "-q", "-m", "third")
	run(clone, "push", "-q", "origin", "main")
	if got, want := run(bare, "rev-parse", "main"), run(clone, "rev-parse", "main"); got != want {
		t.Fatalf("push left the server at %s, want %s", got, want)
	}

	seen := paths.Load().(string)
	for _, want := range []string{"GET /o/r.git/info/refs?service=git-upload-pack", "POST /o/r.git/git-upload-pack", "GET /o/r.git/info/refs?service=git-receive-pack", "POST /o/r.git/git-receive-pack"} {
		if !strings.Contains(seen, want) {
			t.Fatalf("the git host did not see %s:\n%s", want, seen)
		}
	}
	if chunked.Load() == 0 {
		t.Fatal("the push was not sent in chunks")
	}
	if used.Load() < 4 {
		t.Fatalf("only %d answers were compressed:\n%s", used.Load(), seen)
	}
}

// A short progress line, shorter than the token and not a beginning of
// it, is passed on at once: the caller has it while the git host has sent
// nothing more and the answer is still open.
func TestShortProgressLineIsPassedOnAtOnce(t *testing.T) {
	const line = "0013\x02Counting: 1\r"
	release := make(chan struct{})
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(w, line)
		w.(http.Flusher).Flush()
		<-release
		_, _ = io.WriteString(w, "0000")
	}, pushAllow, lfsTestHost)
	req, _ := http.NewRequest(http.MethodPost, px.URL+answerRepo+"git-upload-pack", nil)
	req.Header.Set("X-CV-Token", cfg.store.local())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	first := make([]byte, len(line))
	got := make(chan error, 1)
	go func() {
		_, err := io.ReadFull(resp.Body, first)
		got <- err
	}()
	select {
	case err := <-got:
		if err != nil || string(first) != line {
			t.Fatalf("got %q, err %v", first, err)
		}
	case <-time.After(10 * time.Second):
		close(release)
		t.Fatal("the progress line waited for more of the answer")
	}
	close(release)
	if rest, err := io.ReadAll(resp.Body); err != nil || string(rest) != "0000" {
		t.Fatalf("rest %q, err %v", rest, err)
	}
}

// Text full of beginnings of the token, never the whole of it, passes
// unchanged however it is cut. What waits is the characters at the end that a
// credential could be made of.
func TestTokenBeginningsPassUnchanged(t *testing.T) {
	c := testSent()
	var text []byte
	for _, secret := range c.secrets {
		for n := 1; n < len(secret); n++ {
			if c.carries(secret[:n]) {
				break // one form holds another whole
			}
			text = append(text, secret[:n]...)
			text = append(text, " . "...)
		}
	}
	for _, size := range []int{len(text), 4096, 17, 3, 1} {
		var parts [][]byte
		for i := 0; i < len(text); i += size {
			parts = append(parts, text[i:min(len(text), i+size)])
		}
		out, err, _ := scan(c, parts...)
		if err != io.EOF || !bytes.Equal(out, text) {
			t.Fatalf("pieces of %d: err %v, %d bytes of %d", size, err, len(out), len(text))
		}
	}
	for text, want := range map[string]int{
		"pack data\n": 0, "0013\x02Counting: 1\r": 0, "a line. Basic ": 6, "a line, Basic abc": 9, "a line, abc": 3,
		strings.Repeat("x", 1000): len(lfsTestAuth) - 1,
	} {
		if n := c.waits([]byte(text)); n != want {
			t.Errorf("%q: %d bytes wait, want %d", text[:min(len(text), 30)], n, want)
		}
	}
	// Through the proxy, as one text answer longer than the part read first.
	long := strings.Repeat(string(text), maxAnswerCheck/len(text)+2)
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, long)
	}, pushAllow, lfsTestHost)
	resp, body := lfsDo(t, cfg, http.MethodGet, px.URL+answerRepo+"info/lfs/locks", "")
	if resp.StatusCode != 200 || body != long {
		t.Fatalf("status %d, %d bytes of %d", resp.StatusCode, len(body), len(long))
	}
}

// An answer's last characters wait whatever they are, and a
// pasted token with unusual characters is found wherever it is cut.
func TestPiecesOfAnAnswer(t *testing.T) {
	const edge = 32 << 10
	// The body is read in steps of 32 KiB.
	pieces := func(c *sent, text string) (sizes []int) {
		t.Helper()
		resp := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": {"text/plain"}}, Body: io.NopCloser(strings.NewReader(text)), ContentLength: -1}
		c.checkBody(resp)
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
	with := func(token string, bearer bool) *sent {
		auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+token))
		if bearer {
			auth = "Bearer " + token
		}
		return newSent(lfsTestHost, "x-access-token", token, auth)
	}
	for _, bearer := range []bool{false, true} {
		one, other := with(lfsTestToken, bearer), with(strings.Repeat("Z", len(lfsTestToken)), bearer)
		for _, secret := range one.secrets {
			for n := 1; n < len(secret); n++ {
				if one.carries(secret[:n]) {
					break // one form holds another whole
				}
				text := strings.Repeat("!", edge-n) + secret[:n] + strings.Repeat("!", edge)
				if a, b := pieces(one, text), pieces(other, text); !slices.Equal(a, b) {
					t.Fatalf("%d characters: pieces of %v and of %v", n, a, b)
				}
			}
		}
	}
	for _, token := range []string{"pass word!with:others", "pässwörd-0123456789", "Basic Bearer 0123456789"} {
		for _, bearer := range []bool{false, true} {
			c := with(token, bearer)
			for _, secret := range c.secrets {
				for cut := range len(secret) {
					out, err, _ := scan(c, []byte("before\n"+secret[:cut]), []byte(secret[cut:]+" after"))
					if !errors.Is(err, errTokenInAnswer) || !strings.HasPrefix("before\n", string(out)) {
						t.Fatalf("%q cut at %d: passed on %q, %v", secret, cut, out, err)
					}
				}
			}
		}
	}
	// A body that breaks off does not end with what was waiting.
	src := io.MultiReader(strings.NewReader("a line\nabc"), iotest.ErrReader(io.ErrUnexpectedEOF))
	out, err := io.ReadAll(&scanBody{src: io.NopCloser(src), c: testSent(), buf: make([]byte, 64)})
	if string(out) != "a line\n" || err != io.ErrUnexpectedEOF {
		t.Errorf("broken off: %q %v", out, err)
	}
}

// Answers full of text that looks like the token arrive byte for byte,
// however they are cut.
func TestAnswersThatLookLikeTheToken(t *testing.T) {
	r := mathrand.New(mathrand.NewPCG(7, 7))
	text := func(prefix string, n int) string {
		const chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
		b := []byte(prefix)
		for len(b) < n {
			b = append(b, chars[r.IntN(len(chars))])
		}
		return string(b)
	}
	for i := range 60 {
		prefix := []string{"ghp_", ""}[i%2]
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
			return io.ReadAll(&scanBody{src: io.NopCloser(io.MultiReader(parts...)), c: newSent(lfsTestHost, "me", tok, "Bearer "+tok), buf: make([]byte, 32<<10)})
		}
		if got, err := scan(want); err != nil || !bytes.Equal(got, want) {
			t.Fatalf("answer %d: %d of %d bytes, %v", i, len(got), len(want), err)
		}
		if got, err := scan([]byte("before " + tok + " after")); !errors.Is(err, errTokenInAnswer) || strings.Contains(string(got), tok) {
			t.Fatalf("answer %d: the token itself: %q %v", i, got, err)
		}
	}
}
