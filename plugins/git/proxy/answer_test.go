package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/textproto"
	"strings"
	"sync/atomic"
	"testing"
)

const answerRepo = "/" + lfsTestHost + "/o/r.git/"

// Every kind of path takes only the methods git and git-lfs use for it.
func TestDecideMethods(t *testing.T) {
	t.Parallel()
	h, _ := hostFromPattern(lfsTestHost)
	h.Push = pushAllow
	hosts := []Host{h}
	all := []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "TRACE", "CONNECT", "PROPFIND", "get", ""}
	cases := []struct {
		path, service string
		allowed       []string
	}{
		{"info/refs", "git-upload-pack", []string{"GET"}},
		{"info/refs", "git-receive-pack", []string{"GET"}},
		{"git-upload-pack", "", []string{"POST"}},
		{"git-receive-pack", "", []string{"POST"}},
		{"info/lfs/objects/batch", "", []string{"POST"}},
		{"info/lfs/objects/" + lfsTestOID, "", []string{"GET", "PUT"}},
		{"info/lfs/objects/" + lfsTestOID + "/5", "", []string{"GET", "PUT"}},
		{"gitlab-lfs/objects/" + lfsTestOID, "", []string{"GET", "PUT"}},
		{"gitlab-lfs/objects/" + lfsTestOID + "/5", "", []string{"GET", "PUT"}},
		{"info/lfs/verify", "", []string{"POST"}},
		{"info/lfs/locks", "", []string{"GET", "POST"}},
		{"info/lfs/locks/verify", "", []string{"POST"}},
		{"info/lfs/locks/12/unlock", "", []string{"POST"}},
		{"info/lfs/locks/", "", []string{"POST"}},
	}
	for _, tc := range cases {
		for _, m := range all {
			want := http.StatusMethodNotAllowed
			for _, ok := range tc.allowed {
				if m == ok {
					want = 0
				}
			}
			if d := decide(m, answerRepo+tc.path, tc.service, hosts); d.Code != want {
				t.Errorf("%q %s: code %d, want %d (%s)", m, tc.path, d.Code, want, d.Reason)
			}
		}
	}
}

// A method that makes a server repeat the request, such as TRACE, is
// refused on every path before the token is added: the host is not asked.
func TestOtherMethodsNeverReachTheHost(t *testing.T) {
	var hits atomic.Int32
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "message/http")
		_ = r.Header.Write(w)
	}, pushAllow, lfsTestHost)
	for _, p := range []string{
		"info/refs?service=git-upload-pack", "git-upload-pack", "git-receive-pack",
		"info/lfs/objects/batch", "info/lfs/objects/" + lfsTestOID, "info/lfs/objects/" + lfsTestOID + "/5",
		"gitlab-lfs/objects/" + lfsTestOID, "gitlab-lfs/objects/" + lfsTestOID + "/5",
		"info/lfs/verify", "info/lfs/locks", "info/lfs/locks/verify", "info/lfs/locks/12/unlock",
	} {
		for _, m := range []string{"TRACE", "OPTIONS", "DELETE", "PATCH", "HEAD"} {
			resp, body := lfsDo(t, cfg, m, px.URL+answerRepo+p, "")
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Errorf("%s %s: status %d %s", m, p, resp.StatusCode, body)
			}
			noVaultToken(t, body)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the host got %d requests with the vault's token", n)
	}
}

func refusedAnswer(t *testing.T, resp *http.Response, body string) {
	t.Helper()
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "vault: the answer from "+lfsTestHost+" contains the vault's token, so it was not passed on") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	for k, vs := range resp.Header {
		noVaultToken(t, k+": "+strings.Join(vs, ","))
	}
}

// An answer with the vault's token in a header is refused, on every kind
// of path and for every status, and none of its headers are passed on.
func TestAnswerHeaderWithTheTokenIsRefused(t *testing.T) {
	for _, form := range []string{"auth", "token", "pair"} {
		for _, status := range []int{200, 302, 401, 404, 500} {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				v := r.Header.Get("Authorization")
				switch form {
				case "token":
					v = "t=" + lfsTestToken
				case "pair":
					v = strings.TrimRight(strings.TrimPrefix(v, "Basic "), "=")
				}
				w.Header().Set("X-Request-Echo", v)
				w.Header().Set("X-Other", "kept-out")
				w.Header().Set("Content-Type", "application/x-git-upload-pack-advertisement")
				w.WriteHeader(status)
				_, _ = io.WriteString(w, "001e# service=git-upload-pack\n")
			}, pushAllow, lfsTestHost)
			for _, q := range [][2]string{
				{"GET", "info/refs?service=git-upload-pack"},
				{"POST", "git-upload-pack"},
				{"POST", "info/lfs/objects/batch"},
				{"GET", "info/lfs/objects/" + lfsTestOID},
				{"GET", "info/lfs/locks"},
			} {
				resp, body := lfsDo(t, cfg, q[0], px.URL+answerRepo+q[1], "")
				refusedAnswer(t, resp, body)
				if resp.Header.Get("X-Other") != "" {
					t.Fatalf("%s: headers of a refused answer were passed on: %v", q[1], resp.Header)
				}
			}
		}
	}
}

// A small text or JSON answer that holds the token is refused.
func TestTextAnswerWithTheTokenIsRefused(t *testing.T) {
	escaped := strings.ReplaceAll(lfsTestToken, "-", `\u002d`)
	cases := []struct {
		name, ctype string
		status      int
		body        func(auth string) string
	}{
		{"echoed request", "message/http", 200, func(a string) string { return "TRACE / HTTP/1.1\r\nAuthorization: " + a + "\r\n\r\n" }},
		{"plain text", "text/plain; charset=utf-8", 200, func(a string) string { return "you sent " + a }},
		{"html error page", "text/html", 500, func(a string) string { return "<pre>Authorization: " + a + "</pre>" }},
		{"json", "application/json", 403, func(a string) string { return `{"message":"denied","request":{"authorization":"` + a + `"}}` }},
		{"lfs json", "application/vnd.git-lfs+json", 200, func(string) string { return `{"locks":[],"debug":"` + lfsTestToken + `"}` }},
		{"json with escapes", "application/json", 200, func(string) string { return `{"debug":"` + escaped + `"}` }},
		{"no content type", "", 200, func(a string) string { return a }},
		{"raw token", "text/plain", 404, func(string) string { return "token " + lfsTestToken + " not accepted" }},
		{"after other text", "text/plain", 200, func(a string) string { return strings.Repeat("x", maxAnswerCheck-200) + a }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.ctype == "" {
					w.Header()["Content-Type"] = nil
				} else {
					w.Header().Set("Content-Type", tc.ctype)
				}
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body(r.Header.Get("Authorization")))
			}, pushAllow, lfsTestHost)
			for _, q := range [][2]string{
				{"GET", "info/lfs/locks"},
				{"GET", "info/lfs/objects/" + lfsTestOID},
				{"POST", "info/lfs/verify"},
				{"GET", "info/refs?service=git-upload-pack"},
			} {
				resp, body := lfsDo(t, cfg, q[0], px.URL+answerRepo+q[1], "")
				refusedAnswer(t, resp, body)
			}
		})
	}
}

// Honest answers go on as sent: text and JSON of any length, pack data
// and objects, with their status and headers.
func TestAnswersWithoutTheTokenPassThrough(t *testing.T) {
	long := strings.Repeat("0123456789abcdef", (3*maxAnswerCheck)/16) + "end"
	cases := []struct {
		name, method, path, ctype string
		status                    int
		body                      string
	}{
		{"locks", "GET", "info/lfs/locks", "application/vnd.git-lfs+json", 200, `{"locks":[{"id":"1","path":"a.bin"}]}`},
		{"error text", "POST", "info/lfs/verify", "text/plain", 422, "size does not match"},
		{"long text", "GET", "info/lfs/locks", "text/plain", 200, long},
		{"text of exactly the limit", "GET", "info/lfs/locks", "text/plain", 200, long[:maxAnswerCheck]},
		{"empty", "POST", "info/lfs/verify", "application/json", 200, ""},
		{"advertisement", "GET", "info/refs?service=git-upload-pack", "application/x-git-upload-pack-advertisement", 200, "001e# service=git-upload-pack\n0000"},
		{"pack", "POST", "git-upload-pack", "application/x-git-upload-pack-result", 200, long},
		{"object", "GET", "info/lfs/objects/" + lfsTestOID, "application/octet-stream", 200, long},
		{"not found", "GET", "info/refs?service=git-upload-pack", "text/html", 404, "<h1>Not Found</h1>"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ctype)
				w.Header().Set("X-Request-Id", "abc")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}, pushAllow, lfsTestHost)
			resp, body := lfsDo(t, cfg, tc.method, px.URL+answerRepo+tc.path, "")
			if resp.StatusCode != tc.status || body != tc.body {
				t.Fatalf("status %d, body of %d bytes, want %d and %d bytes", resp.StatusCode, len(body), tc.status, len(tc.body))
			}
			if resp.Header.Get("Content-Type") != tc.ctype || resp.Header.Get("X-Request-Id") != "abc" {
				t.Fatalf("headers %v", resp.Header)
			}
		})
	}
}

// A trailer comes after the body, too late to refuse the answer: one that
// holds the token is dropped, the others are kept.
func TestTrailerWithTheTokenIsDropped(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Trailer", "X-Echo, X-Sum")
		w.Header().Set("Content-Type", "application/x-git-upload-pack-result")
		_, _ = io.WriteString(w, "0000")
		w.Header().Set("X-Echo", r.Header.Get("Authorization"))
		w.Header().Set("X-Sum", "abc")
		w.Header().Set(http.TrailerPrefix+"X-Late", lfsTestToken)
	}, pushAllow, lfsTestHost)
	req, _ := http.NewRequest(http.MethodPost, px.URL+answerRepo+"git-upload-pack", strings.NewReader("0000"))
	req.Header.Set("X-CV-Token", cfg.store.local())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(body) != "0000" {
		t.Fatalf("status %d body %q err %v", resp.StatusCode, body, err)
	}
	if resp.Trailer.Get("X-Sum") != "abc" {
		t.Fatalf("an honest trailer was lost: %v", resp.Trailer)
	}
	for k, vs := range resp.Trailer {
		noVaultToken(t, k+": "+strings.Join(vs, ","))
	}
}

// An interim answer (1xx) is not passed on: its headers would reach the
// Mac before the final answer is checked.
func TestInterimAnswerIsNotPassedOn(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Link", "<"+r.Header.Get("Authorization")+">")
		w.WriteHeader(http.StatusEarlyHints)
		w.Header().Del("Link")
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		_, _ = io.WriteString(w, `{"locks":[]}`)
	}, pushAllow, lfsTestHost)
	var interim []string
	trace := &httptrace.ClientTrace{Got1xxResponse: func(code int, h textproto.MIMEHeader) error {
		interim = append(interim, h.Get("Link"))
		return nil
	}}
	req, _ := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), http.MethodGet, px.URL+answerRepo+"info/lfs/locks", nil)
	req.Header.Set("X-CV-Token", cfg.store.local())
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || string(body) != `{"locks":[]}` {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	if len(interim) != 0 {
		t.Fatalf("an interim answer reached the Mac: %q", interim)
	}
}

// An answer without a body has nothing to search, so the encoding it
// names does not get it refused: an upload or a verify call that worked
// is not reported as failed.
func TestAnswerWithoutABodyMayNameAnEncoding(t *testing.T) {
	code, length := 200, "0"
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Encoding", "gzip")
		if length != "" {
			w.Header().Set("Content-Length", length)
		}
		w.WriteHeader(code)
	}, pushAllow, lfsTestHost)
	for _, c := range []int{200, 201, 204, 304} {
		for _, length = range []string{"0", ""} {
			if code = c; length == "" && c < 204 {
				continue // a body of unknown length: not this case
			}
			for _, q := range [][3]string{
				{"POST", "info/lfs/verify", `{"oid":"` + lfsTestOID + `","size":5}`},
				{"PUT", "info/lfs/objects/" + lfsTestOID, "hello"},
				{"GET", "info/refs?service=git-upload-pack", ""},
			} {
				resp, body := lfsDo(t, cfg, q[0], px.URL+answerRepo+q[1], q[2])
				if resp.StatusCode != c || body != "" || resp.Header.Get("Content-Encoding") != "" {
					t.Errorf("%s %s answered %d: the caller got %d %q, encoding %q", q[0], q[1], c, resp.StatusCode, body, resp.Header.Get("Content-Encoding"))
				}
			}
		}
	}
}
