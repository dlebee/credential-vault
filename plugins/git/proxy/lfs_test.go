package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	lfsTestToken = "lab-token-not-a-real-credential"
	lfsTestHost  = "git.example.invalid"
	lfsTestOID   = "4d7a214614ab2935c943f9e0ff69d22eadbb8f32b1258daaa5e2ca24d17e2393"
)

var lfsTestAuth = "Basic " + base64.StdEncoding.EncodeToString([]byte("x-access-token:"+lfsTestToken))

// lfsProxy serves the git handler on a local listener. Every request the
// proxy sends to a git host goes to up. Each host gets a pasted token.
func lfsProxy(t *testing.T, up http.HandlerFunc, push string, patterns ...string) (*config, *httptest.Server) {
	t.Helper()
	cfg := testConfig(t, nil)
	srv := httptest.NewTLSServer(up)
	t.Cleanup(srv.Close)
	addr := srv.Listener.Addr().String()
	cfg.client = &http.Client{Transport: &http.Transport{DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
		return tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true})
	}}}
	var hosts []Host
	for _, p := range patterns {
		h, err := hostFromPattern(p)
		if err != nil {
			t.Fatal(err)
		}
		h.Push = push
		hosts = append(hosts, h)
	}
	if err := cfg.store.setHosts(hosts); err != nil {
		t.Fatal(err)
	}
	for _, h := range hosts {
		if err := cfg.store.pasteToken(h.ID, lfsTestToken); err != nil {
			t.Fatal(err)
		}
	}
	px := httptest.NewServer(gitHandler(cfg))
	t.Cleanup(px.Close)
	return cfg, px
}

// lfsDo sends one request as git on the Mac does, with the local token.
func lfsDo(t *testing.T, cfg *config, method, target, body string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, target, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-CV-Token", cfg.store.local())
	if strings.HasSuffix(target, "/objects/batch") {
		req.Header.Set("Content-Type", "application/vnd.git-lfs+json; charset=utf-8")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(b)
}

const lfsBatchPath = "/" + lfsTestHost + "/o/r.git/info/lfs/objects/batch"

// lfsBatchAnswer asks for a batch and returns the answer the Mac gets.
func lfsBatchAnswer(t *testing.T, cfg *config, px *httptest.Server) (*http.Response, string) {
	t.Helper()
	return lfsDo(t, cfg, http.MethodPost, px.URL+lfsBatchPath, `{"operation":"download","objects":[{"oid":"`+lfsTestOID+`","size":5}]}`)
}

// noVaultToken fails when body holds the vault's token in any form.
func noVaultToken(t *testing.T, body string) {
	t.Helper()
	for _, s := range []string{lfsTestToken, strings.TrimPrefix(lfsTestAuth, "Basic "), strings.TrimRight(strings.TrimPrefix(lfsTestAuth, "Basic "), "=")} {
		if strings.Contains(body, s) {
			t.Fatalf("the vault's token reached the Mac:\n%s", body)
		}
	}
}

func lfsJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type lfsAction struct {
	Href   string            `json:"href"`
	Header map[string]string `json:"header"`
}

// plainLinks checks that every download link of actions has a ticket and
// the address the local token is not sent to, and returns the actions
// with those links as they would be without.
func plainLinks(t *testing.T, px *httptest.Server, actions map[string]lfsAction) map[string]lfsAction {
	t.Helper()
	out := map[string]lfsAction{}
	for name, a := range actions {
		if name == "download" {
			a.Href = plainLink(t, px, a.Href)
		}
		out[name] = a
	}
	return out
}

func plainLink(t *testing.T, px *httptest.Server, href string) string {
	t.Helper()
	at := strings.Replace(px.URL, "127.0.0.1", ticketHost, 1)
	rest, ok := strings.CutPrefix(href, at)
	i := strings.LastIndex(rest, ticketParam)
	if !ok || i < 1 {
		t.Fatalf("download link %q has no ticket", href)
	}
	return px.URL + rest[:i-1]
}

type lfsAnswer struct {
	Header  map[string]string `json:"header"`
	Objects []struct {
		OID     string               `json:"oid"`
		Size    int64                `json:"size"`
		Actions map[string]lfsAction `json:"actions"`
		Header  map[string]string    `json:"header"`
	} `json:"objects"`
}

func parseLFSAnswer(t *testing.T, body string) lfsAnswer {
	t.Helper()
	var a lfsAnswer
	if err := json.Unmarshal([]byte(body), &a); err != nil {
		t.Fatalf("answer is not JSON: %v\n%s", err, body)
	}
	if len(a.Objects) == 0 {
		t.Fatalf("no objects in %s", body)
	}
	return a
}

// A git host that puts the request's own Authorization in every action,
// as Gitea and Forgejo do: the links come back through the channel and
// the token stays in the vault.
func TestLFSBatchSameHostActionsComeBackThroughTheChannel(t *testing.T) {
	repo := "https://" + lfsTestHost + "/o/r.git"
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		lfsJSON(w, 200, map[string]any{"transfer": "basic", "objects": []any{map[string]any{
			"oid": lfsTestOID, "size": 5, "authenticated": true,
			"actions": map[string]any{
				"download": map[string]any{"href": repo + "/info/lfs/objects/" + lfsTestOID, "header": map[string]string{"Authorization": auth}},
				"upload":   map[string]any{"href": repo + "/info/lfs/objects/" + lfsTestOID + "/5", "header": map[string]string{"authorization": auth, "Transfer-Encoding": "chunked"}},
				"verify":   map[string]any{"href": repo + "/info/lfs/verify", "header": map[string]string{"AUTHORIZATION": auth, "Accept": "application/vnd.git-lfs"}, "expires_in": 3600},
			},
		}}})
	}, pushDenied, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("Content-Length %d for a body of %d", resp.ContentLength, len(body))
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/vnd.git-lfs+json" {
		t.Fatalf("Content-Type %q", ct)
	}
	got := parseLFSAnswer(t, body).Objects[0]
	local := px.URL + "/" + lfsTestHost + "/o/r.git"
	want := map[string]lfsAction{
		"download": {Href: local + "/info/lfs/objects/" + lfsTestOID, Header: map[string]string{}},
		"upload":   {Href: local + "/info/lfs/objects/" + lfsTestOID + "/5", Header: map[string]string{"Transfer-Encoding": "chunked"}},
		"verify":   {Href: local + "/info/lfs/verify", Header: map[string]string{"Accept": "application/vnd.git-lfs"}},
	}
	if plain := plainLinks(t, px, got.Actions); !reflect.DeepEqual(plain, want) {
		t.Fatalf("actions\n got %+v\nwant %+v", plain, want)
	}
	if got.OID != lfsTestOID || got.Size != 5 || !strings.Contains(body, `"expires_in":3600`) || !strings.Contains(body, `"authenticated":true`) {
		t.Fatalf("other fields changed: %s", body)
	}
}

// GitLab's links use its own object path and carry a credential made for
// the transfer. They come back through the channel too, without it.
func TestLFSBatchGitLabLinks(t *testing.T) {
	repo := "https://" + lfsTestHost + "/group/sub/project.git"
	const perTransfer = "Basic bGZzLXVzZXI6cGVyLXRyYW5zZmVyLXRva2Vu"
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{
			"oid": lfsTestOID, "size": 5,
			"actions": map[string]any{
				"download": map[string]any{"href": repo + "/gitlab-lfs/objects/" + lfsTestOID + "?download_mode=proxy", "header": map[string]string{"Authorization": perTransfer}},
				"upload":   map[string]any{"href": repo + "/gitlab-lfs/objects/" + lfsTestOID + "/5", "header": map[string]string{"Authorization": perTransfer, "Content-Type": "application/octet-stream"}},
			},
		}}})
	}, pushDenied, lfsTestHost)
	resp, body := lfsDo(t, cfg, http.MethodPost, px.URL+"/"+lfsTestHost+"/group/sub/project.git/info/lfs/objects/batch", `{"operation":"download"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	if strings.Contains(body, "bGZzLXVzZXI6") {
		t.Fatalf("the host's transfer credential reached the Mac: %s", body)
	}
	local := px.URL + "/" + lfsTestHost + "/group/sub/project.git"
	want := map[string]lfsAction{
		"download": {Href: local + "/gitlab-lfs/objects/" + lfsTestOID + "?download_mode=proxy", Header: map[string]string{}},
		"upload":   {Href: local + "/gitlab-lfs/objects/" + lfsTestOID + "/5", Header: map[string]string{"Content-Type": "application/octet-stream"}},
	}
	if got := plainLinks(t, px, parseLFSAnswer(t, body).Objects[0].Actions); !reflect.DeepEqual(got, want) {
		t.Fatalf("actions\n got %+v\nwant %+v", got, want)
	}
}

// GitHub answers with presigned links to its storage hosts. Those links
// and their headers reach git-lfs as they were sent: the answer is
// written again, and every value in it is the same.
func TestLFSBatchPresignedLinksAreLeftAlone(t *testing.T) {
	download := "https://github-cloud.githubusercontent.com/alambic/media/1/4d/7a/" + lfsTestOID + "?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc%2Fdef&actor_id=1"
	upload := "https://github-cloud.s3.amazonaws.com/alambic/media/1/4d/7a/" + lfsTestOID + "?x-id=PutObject"
	verify := "https://lfs.github.com/acme/widgets/objects/" + lfsTestOID + "/verify"
	answer := map[string]any{"transfer": "basic", "hash_algo": "sha256", "objects": []any{map[string]any{
		"oid": lfsTestOID, "size": 12345678901, "authenticated": true,
		"actions": map[string]any{
			"download": map[string]any{"href": download, "expires_at": "2026-12-27T20:00:00Z", "expires_in": 3600},
			"upload":   map[string]any{"href": upload, "header": map[string]string{"x-amz-content-sha256": lfsTestOID, "x-amz-date": "20261227T190000Z"}},
			"verify":   map[string]any{"href": verify, "header": map[string]string{"Authorization": "RemoteAuth storage-grant-1", "Accept": "application/vnd.git-lfs+json"}},
		},
	}}}
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { lfsJSON(w, 200, answer) }, pushDenied, "github.com")
	resp, body := lfsDo(t, cfg, http.MethodPost, px.URL+"/github.com/acme/widgets.git/info/lfs/objects/batch", `{"operation":"download"}`)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	sent, _ := json.Marshal(answer)
	var got, want any
	if err := json.Unmarshal([]byte(body), &got); err != nil {
		t.Fatal(err)
	}
	_ = json.Unmarshal(sent, &want)
	if !reflect.DeepEqual(got, want) || !strings.Contains(body, "12345678901") || !strings.Contains(body, "abc%2Fdef&actor_id=1") {
		t.Fatalf("answer changed\n got %s\nwant %s", body, sent)
	}
	if resp.ContentLength != int64(len(body)) {
		t.Fatalf("Content-Length %d for a body of %d", resp.ContentLength, len(body))
	}
}

// A link to another host that carries the vault's Authorization loses
// that field only. The same name on another port is another host.
func TestLFSBatchOtherHostLinkLosesTheVaultAuthorization(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{
			"oid": lfsTestOID, "size": 5,
			"actions": map[string]any{
				"download": map[string]any{"href": "https://storage.example.net/b/" + lfsTestOID + "?sig=1", "header": map[string]string{"authorization": auth, "x-amz-date": "20261227T190000Z"}},
				"upload":   map[string]any{"href": "https://" + lfsTestHost + ":8443/o/r.git/info/lfs/objects/" + lfsTestOID, "header": map[string]string{"Authorization": "token " + lfsTestToken, "X-Keep": "1"}},
			},
		}}})
	}, pushDenied, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	want := map[string]lfsAction{
		"download": {Href: "https://storage.example.net/b/" + lfsTestOID + "?sig=1", Header: map[string]string{"x-amz-date": "20261227T190000Z"}},
		"upload":   {Href: "https://" + lfsTestHost + ":8443/o/r.git/info/lfs/objects/" + lfsTestOID, Header: map[string]string{"X-Keep": "1"}},
	}
	if got := parseLFSAnswer(t, body).Objects[0].Actions; !reflect.DeepEqual(got, want) {
		t.Fatalf("actions\n got %+v\nwant %+v", got, want)
	}
}

// Some servers repeat the request's Authorization outside the actions.
func TestLFSBatchEchoOutsideActionsIsRemoved(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		lfsJSON(w, 200, map[string]any{
			"header":        map[string]string{"Authorization": auth, "X-Keep": "1"},
			"authorization": auth,
			"objects": []any{map[string]any{
				"oid": lfsTestOID, "size": 5,
				"header": map[string]string{"authorization": auth},
				"_links": map[string]any{"download": map[string]any{"href": "https://" + lfsTestHost + "/o/r.git/info/lfs/objects/" + lfsTestOID, "header": map[string]string{"Authorization": auth}}},
			}},
		})
	}, pushDenied, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	a := parseLFSAnswer(t, body)
	if !reflect.DeepEqual(a.Header, map[string]string{"X-Keep": "1"}) || len(a.Objects[0].Header) != 0 {
		t.Fatalf("headers %+v %+v", a.Header, a.Objects[0].Header)
	}
	if !strings.Contains(body, `"href":"`+strings.Replace(px.URL, "127.0.0.1", ticketHost, 1)+"/"+lfsTestHost+"/o/r.git/info/lfs/objects/"+lfsTestOID+"?"+ticketParam) {
		t.Fatalf("link not rewritten: %s", body)
	}
}

// An answer the proxy cannot make safe is refused, never passed on.
func TestLFSBatchRefusedAnswers(t *testing.T) {
	basic := strings.TrimPrefix(lfsTestAuth, "Basic ")
	cases := []struct {
		name string
		code int
		ct   string
		body func(auth string) string
		want string
	}{
		{name: "token in a link to another host", code: 200, body: func(string) string {
			return `{"objects":[{"oid":"x","actions":{"download":{"href":"https://storage.example.net/x?token=` + lfsTestToken + `"}}}]}`
		}, want: "contains the vault's token"},
		{name: "token in another header field", code: 200, body: func(auth string) string {
			return `{"objects":[{"oid":"x","actions":{"download":{"href":"https://storage.example.net/x","header":{"X-Auth":"` + auth + `"}}}}]}`
		}, want: "contains the vault's token"},
		{name: "token written with escapes", code: 200, body: func(string) string {
			return `{"message":"\u006c` + lfsTestToken[1:] + `"}`
		}, want: "contains the vault's token"},
		{name: "token as a name", code: 200, body: func(string) string {
			return `{"` + basic + `":1}`
		}, want: "contains the vault's token"},
		{name: "token in a text error", code: 422, ct: "text/plain", body: func(auth string) string {
			return "bad request with " + auth
		}, want: "contains the vault's token"},
		{name: "token in a JSON error", code: 403, body: func(string) string {
			return `{"message":"no access for ` + lfsTestToken + `"}`
		}, want: "contains the vault's token"},
		{name: "too large", code: 200, body: func(string) string {
			return `{"message":"` + strings.Repeat("a", maxLFSBatch) + `"}`
		}, want: "is too large to check"},
		{name: "too large error", code: 500, ct: "text/plain", body: func(string) string {
			return strings.Repeat("a", maxLFSBatch+1)
		}, want: "is too large to check"},
		{name: "not JSON", code: 200, body: func(string) string { return "<html>sign in</html>" }, want: "is not JSON"},
		{name: "not JSON with another content type", code: 200, ct: "text/html", body: func(auth string) string { return "<html>" + auth + "</html>" }, want: "is not JSON"},
		{name: "JSON list", code: 200, body: func(string) string { return `[{"objects":[]}]` }, want: "is not JSON"},
		{name: "JSON then more", code: 200, body: func(auth string) string { return `{"objects":[]} {"a":"` + auth + `"}` }, want: "is not JSON"},
		{name: "empty", code: 200, body: func(string) string { return "" }, want: "is not JSON"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				ct := tc.ct
				if ct == "" {
					ct = "application/vnd.git-lfs+json"
				}
				w.Header().Set("Content-Type", ct)
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body(r.Header.Get("Authorization")))
			}, pushDenied, lfsTestHost)
			resp, body := lfsBatchAnswer(t, cfg, px)
			noVaultToken(t, body)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "vault: the Git LFS answer from "+lfsTestHost+" "+tc.want) {
				t.Fatalf("status %d %.200s", resp.StatusCode, body)
			}
			if ct := resp.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/plain") {
				t.Fatalf("Content-Type %q", ct)
			}
			if resp.ContentLength != int64(len(body)) {
				t.Fatalf("Content-Length %d for a body of %d", resp.ContentLength, len(body))
			}
		})
	}
}

// An answer in an encoding the proxy did not ask for cannot be checked.
func TestLFSBatchRefusesAnEncodingItCannotRead(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
		w.Header().Set("Content-Encoding", "br")
		_, _ = io.WriteString(w, "\x0b\x02\x80{}\x03")
	}, pushDenied, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "compressed in a way the vault cannot read") {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	if enc := resp.Header.Get("Content-Encoding"); enc != "" {
		t.Fatalf("Content-Encoding %q on the refusal", enc)
	}
}

// The host's own error answers reach git-lfs with their status and text.
func TestLFSBatchErrorAnswersPassThrough(t *testing.T) {
	cases := []struct {
		name string
		code int
		ct   string
		body string
	}{
		{name: "JSON message", code: 404, ct: "application/vnd.git-lfs+json", body: `{"message":"Repository not found","documentation_url":"https://docs.example.com/lfs?a=1&b=<2>","request_id":"r-1"}`},
		{name: "text", code: 422, ct: "text/plain; charset=utf-8", body: "Validation failed\n"},
		{name: "rate limit", code: 429, ct: "application/json", body: `{"message":"slow down"}`},
		{name: "server error page", code: 500, ct: "text/html", body: "<html>oops</html>"},
		{name: "no body", code: 403, ct: "text/plain", body: ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", tc.ct)
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}, pushDenied, lfsTestHost)
			resp, body := lfsBatchAnswer(t, cfg, px)
			if resp.StatusCode != tc.code || body != tc.body || resp.Header.Get("Content-Type") != tc.ct {
				t.Fatalf("status %d type %q body %q", resp.StatusCode, resp.Header.Get("Content-Type"), body)
			}
			if resp.ContentLength != int64(len(body)) {
				t.Fatalf("Content-Length %d for a body of %d", resp.ContentLength, len(body))
			}
		})
	}
}

// A 401 on a batch is still the vault's 403 message.
func TestLFSBatchUnauthorizedIsStillForbidden(t *testing.T) {
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Lfs-Authenticate", `Basic realm="lfs"`)
		lfsJSON(w, 401, map[string]string{"message": "Credentials needed " + r.Header.Get("Authorization")})
	}, pushDenied, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	noVaultToken(t, body)
	if resp.StatusCode != http.StatusForbidden || !strings.Contains(body, "rejected the vault's token") || resp.Header.Get("Lfs-Authenticate") != "" {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
}

// Other requests are not read: an object's bytes go through as sent.
func TestLFSObjectDownloadIsNotRewritten(t *testing.T) {
	content := `{"objects":[{"actions":{"download":{"href":"https://` + lfsTestHost + `/o/r.git/info/lfs/objects/` + lfsTestOID + `"}}}]}`
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = io.WriteString(w, content)
	}, pushDenied, lfsTestHost)
	resp, body := lfsDo(t, cfg, http.MethodGet, px.URL+"/"+lfsTestHost+"/o/r.git/info/lfs/objects/"+lfsTestOID, "")
	if resp.StatusCode != 200 || body != content {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
}

// The links in a rewritten answer are requests the proxy accepts, and it
// adds the vault's token to each. Uploads still obey the push switch.
func TestLFSFollowUpRequestsGoThroughTheVault(t *testing.T) {
	for _, style := range []struct{ name, download, upload, verify string }{
		{name: "info/lfs", download: "/info/lfs/objects/" + lfsTestOID, upload: "/info/lfs/objects/" + lfsTestOID + "/5", verify: "/info/lfs/verify"},
		{name: "gitlab-lfs", download: "/gitlab-lfs/objects/" + lfsTestOID, upload: "/gitlab-lfs/objects/" + lfsTestOID + "/5"},
	} {
		for _, push := range []string{pushAllow, pushDenied} {
			t.Run(style.name+"/push "+push, func(t *testing.T) {
				var mu sync.Mutex
				var seen []string
				repo := "https://" + lfsTestHost + "/o/r.git"
				cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
					auth := r.Header.Get("Authorization")
					if strings.HasSuffix(r.URL.Path, "/objects/batch") {
						actions := map[string]any{
							"download": map[string]any{"href": repo + style.download, "header": map[string]string{"Authorization": auth}},
							"upload":   map[string]any{"href": repo + style.upload, "header": map[string]string{"Authorization": auth}},
						}
						if style.verify != "" {
							actions["verify"] = map[string]any{"href": repo + style.verify, "header": map[string]string{"Authorization": auth}}
						}
						lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{"oid": lfsTestOID, "size": 5, "actions": actions}}})
						return
					}
					b, _ := io.ReadAll(r.Body)
					mu.Lock()
					seen = append(seen, r.Method+" "+r.Host+r.URL.Path+" "+auth+" "+string(b))
					mu.Unlock()
					_, _ = io.WriteString(w, "hello")
				}, push, lfsTestHost)
				resp, body := lfsBatchAnswer(t, cfg, px)
				if resp.StatusCode != 200 {
					t.Fatalf("status %d %s", resp.StatusCode, body)
				}
				noVaultToken(t, body)
				actions := parseLFSAnswer(t, body).Objects[0].Actions
				var want []string
				for _, step := range []struct{ action, method, path, body string }{
					{"download", http.MethodGet, style.download, ""},
					{"upload", http.MethodPut, style.upload, "hello"},
					{"verify", http.MethodPost, style.verify, `{"oid":"` + lfsTestOID + `","size":5}`},
				} {
					if step.path == "" {
						continue
					}
					href := actions[step.action].Href
					if step.action == "download" {
						plainLink(t, px, href)
					} else if !strings.HasPrefix(href, px.URL+"/"+lfsTestHost+"/") {
						t.Fatalf("%s link %q does not go through the channel", step.action, href)
					}
					resp, got := lfsDo(t, cfg, step.method, href, step.body)
					if step.action == "upload" && push == pushDenied {
						if resp.StatusCode != http.StatusForbidden || !strings.Contains(got, "pushing to "+lfsTestHost+" is turned off") {
							t.Fatalf("upload with push off: %d %s", resp.StatusCode, got)
						}
						continue
					}
					if resp.StatusCode != 200 || got != "hello" {
						t.Fatalf("%s: %d %s", step.action, resp.StatusCode, got)
					}
					want = append(want, step.method+" "+lfsTestHost+"/o/r.git"+step.path+" "+lfsTestAuth+" "+step.body)
				}
				mu.Lock()
				defer mu.Unlock()
				if !reflect.DeepEqual(seen, want) {
					t.Fatalf("the git host saw\n %q\nwant\n %q", seen, want)
				}
			})
		}
	}
}

func TestDecideLFSActionPaths(t *testing.T) {
	t.Parallel()
	open, _ := hostFromPattern(lfsTestHost)
	open.Push = pushAllow
	closed, _ := hostFromPattern("closed.example.com")
	closed.Push = pushDenied
	hosts := []Host{open, closed}
	cases := []struct {
		method, path string
		code         int
		push         bool
	}{
		{"GET", "/git.example.invalid/o/r.git/info/lfs/objects/" + lfsTestOID, 0, false},
		{"PUT", "/git.example.invalid/o/r.git/info/lfs/objects/" + lfsTestOID, 0, true},
		{"PUT", "/git.example.invalid/o/r.git/info/lfs/objects/" + lfsTestOID + "/5", 0, true},
		{"POST", "/git.example.invalid/o/r.git/info/lfs/verify", 0, false},
		{"GET", "/git.example.invalid/g/s/p.git/gitlab-lfs/objects/" + lfsTestOID, 0, false},
		{"PUT", "/git.example.invalid/g/s/p.git/gitlab-lfs/objects/" + lfsTestOID + "/5", 0, true},
		{"GET", "/closed.example.com/o/r.git/info/lfs/objects/" + lfsTestOID + "/5", 0, false},
		{"POST", "/closed.example.com/o/r.git/info/lfs/verify", 0, false},
		{"GET", "/closed.example.com/o/r.git/gitlab-lfs/objects/" + lfsTestOID, 0, false},
		{"PUT", "/closed.example.com/o/r.git/info/lfs/objects/" + lfsTestOID, 403, true},
		{"PUT", "/closed.example.com/o/r.git/info/lfs/objects/" + lfsTestOID + "/5", 403, true},
		{"PUT", "/closed.example.com/o/r.git/gitlab-lfs/objects/" + lfsTestOID, 403, true},
		{"PUT", "/closed.example.com/o/r.git/gitlab-lfs/objects/" + lfsTestOID + "/5", 403, true},
		{"GET", "/git.example.invalid/o/r.git/info/lfs/objects/" + lfsTestOID + "/5/x", 403, false},
		{"GET", "/git.example.invalid/o/r.git/info/lfs/objects/" + lfsTestOID + "/name.bin", 403, false},
		{"GET", "/git.example.invalid/o/r.git/gitlab-lfs/objects/short", 403, false},
		{"GET", "/git.example.invalid/o/r.git/gitlab-lfs/objects/batch", 403, false},
		{"POST", "/git.example.invalid/o/r.git/info/lfs/verify/x", 403, false},
		{"GET", "/git.example.invalid/o/r.git/gitlab-lfs", 403, false},
		{"GET", "/git.example.invalid/api/v4/user", 403, false},
		{"POST", "/git.example.invalid/o/r.git/info/lfs/locks", 0, true},
		{"POST", "/git.example.invalid/o/r.git/info/lfs/locks/12/unlock", 0, true},
		{"GET", "/closed.example.com/o/r.git/info/lfs/locks", 0, false},
		{"POST", "/closed.example.com/o/r.git/info/lfs/locks/verify", 0, false},
		{"POST", "/closed.example.com/o/r.git/info/lfs/locks", 403, true},
		{"POST", "/closed.example.com/o/r.git/info/lfs/locks/", 403, true},
		{"POST", "/closed.example.com/o/r.git/info/lfs/locks/12/unlock", 403, true},
		{"POST", "/closed.example.com/o/r.git/info/lfs/locks/verify/unlock", 403, true},
	}
	for _, tc := range cases {
		d := decide(tc.method, tc.path, "", hosts)
		if d.Code != tc.code || d.Push != tc.push {
			t.Errorf("%s %s: code %d push %v, want %d %v (%s)", tc.method, tc.path, d.Code, d.Push, tc.code, tc.push, d.Reason)
		}
	}
}

// The rewritten links use the address the request came in on, so a Host
// header that is not an address is refused before anything is sent.
func TestLFSBatchBadHostHeader(t *testing.T) {
	reached := false
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) { reached = true }, pushDenied, lfsTestHost)
	for _, host := range []string{"evil.example/x?", "a b", "user@127.0.0.1:1", `x"y`, "evil.example", "127.0.0.1.evil.example:80"} {
		req, _ := http.NewRequest(http.MethodPost, px.URL+lfsBatchPath, strings.NewReader(`{"operation":"download"}`))
		req.Host = host
		req.Header.Set("Content-Type", lfsJSONType)
		req.Header.Set("X-CV-Token", cfg.store.local())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("Host %q: status %d", host, resp.StatusCode)
		}
	}
	if reached {
		t.Fatal("a request with a bad Host header reached the git host")
	}
}

// Real git-lfs against a git host that answers as Gitea does: it downloads,
// uploads and verifies through the channel with only the local token.
func TestGitLFSClientThroughTheChannel(t *testing.T) {
	gitLFSClientThroughTheChannel(t, func(h http.HandlerFunc) http.HandlerFunc { return h }, giteaLinks)
}

// The same against a git host whose links have a shape of their own, as
// Gogs writes them: git-lfs asks each one through the channel with the
// ticket the proxy put on it.
func TestGitLFSClientWithOtherLinkShapes(t *testing.T) {
	gitLFSClientThroughTheChannel(t, func(h http.HandlerFunc) http.HandlerFunc { return h }, lfsLinks{object: "objects/basic/", verify: "objects/basic/verify"})
}

// lfsLinks is how a stand-in git host writes its links, under info/lfs/.
type lfsLinks struct {
	object, verify string
	// size: the upload link ends in the object's size.
	size bool
}

var giteaLinks = lfsLinks{object: "objects/", verify: "verify", size: true}

// The same against a git host that compresses every answer it may.
func TestGitLFSClientWithACompressingHost(t *testing.T) {
	var used atomic.Int32
	gitLFSClientThroughTheChannel(t, func(h http.HandlerFunc) http.HandlerFunc { return gzipUpstream(&used, h) }, giteaLinks)
	if used.Load() == 0 {
		t.Fatal("the git host was never asked for gzip")
	}
}

func gitLFSClientThroughTheChannel(t *testing.T, wrap func(http.HandlerFunc) http.HandlerFunc, links lfsLinks) {
	git, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git is not installed")
	}
	if _, err := exec.LookPath("git-lfs"); err != nil {
		t.Skip("git-lfs is not installed")
	}
	stored := []byte("stored on the git host\n")
	sum := sha256.Sum256(stored)
	storedOID := hex.EncodeToString(sum[:])
	var mu sync.Mutex
	objects := map[string][]byte{storedOID: stored}
	var seen, verified []string
	repo := "https://" + lfsTestHost + "/o/r.git"
	cfg, px := lfsProxy(t, wrap(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.Method+" "+r.URL.Path)
		if auth != lfsTestAuth || r.Header.Get("X-CV-Token") != "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		sub := strings.TrimPrefix(r.URL.Path, "/o/r.git/info/lfs/")
		switch {
		case sub == "objects/batch":
			var in struct {
				Operation string
				Objects   []struct {
					OID  string
					Size int64
				}
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			var out []any
			for _, o := range in.Objects {
				actions := map[string]any{}
				if in.Operation == "download" {
					actions["download"] = map[string]any{"href": repo + "/info/lfs/" + links.object + o.OID, "header": map[string]string{"Authorization": auth}}
				} else {
					up := repo + "/info/lfs/" + links.object + o.OID
					if links.size {
						up += "/" + strconv.FormatInt(o.Size, 10)
					}
					actions["upload"] = map[string]any{"href": up, "header": map[string]string{"Authorization": auth, "Transfer-Encoding": "chunked"}}
					actions["verify"] = map[string]any{"href": repo + "/info/lfs/" + links.verify, "header": map[string]string{"Authorization": auth, "Accept": "application/vnd.git-lfs+json"}}
				}
				out = append(out, map[string]any{"oid": o.OID, "size": o.Size, "actions": actions})
			}
			lfsJSON(w, 200, map[string]any{"transfer": "basic", "objects": out})
		case r.URL.RawQuery != "":
			t.Errorf("the git host was asked %s", r.URL.RequestURI())
		case sub == links.verify && r.Method == http.MethodPost:
			var in struct{ OID string }
			_ = json.NewDecoder(r.Body).Decode(&in)
			verified = append(verified, in.OID)
		case strings.HasPrefix(sub, links.object) && r.Method == http.MethodGet:
			b, ok := objects[strings.TrimPrefix(sub, links.object)]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(b)
		case strings.HasPrefix(sub, links.object) && r.Method == http.MethodPut:
			oid, _, _ := strings.Cut(strings.TrimPrefix(sub, links.object), "/")
			objects[oid], _ = io.ReadAll(r.Body)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}), pushAllow, lfsTestHost)

	home, work := t.TempDir(), t.TempDir()
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + home, "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + filepath.Join(home, "gitconfig"), "GIT_TERMINAL_PROMPT=0", "GIT_TRACE=1", "GIT_CURL_VERBOSE=1"}
	// The same two rules the exported git config holds.
	global := fmt.Sprintf("[http \"%s/\"]\n\textraHeader = X-CV-Token: %s\n[url \"%s/%s/\"]\n\tinsteadOf = https://%s/\n[credential]\n\thelper =\n", px.URL, cfg.store.local(), px.URL, lfsTestHost, lfsTestHost)
	if err := os.WriteFile(filepath.Join(home, "gitconfig"), []byte(global), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(stdin string, args ...string) (string, string) {
		t.Helper()
		cmd := exec.Command(git, args...)
		cmd.Dir, cmd.Env, cmd.Stdin = work, env, strings.NewReader(stdin)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		if err := cmd.Run(); err != nil {
			t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
		}
		return stdout.String(), stderr.String()
	}
	run("", "init", "-q")
	run("", "remote", "add", "origin", repo)

	pointer := fmt.Sprintf("version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %d\n", storedOID, len(stored))
	out, trace := run(pointer, "lfs", "smudge")
	if out != string(stored) {
		t.Fatalf("download gave %q\n%s", out, trace)
	}
	noVaultToken(t, trace)

	mine := "made on the Mac\n"
	out, _ = run(mine, "lfs", "clean")
	_, oid, _ := strings.Cut(out, "oid sha256:")
	oid, _, _ = strings.Cut(oid, "\n")
	_, trace = run("", "lfs", "push", "--object-id", "origin", oid)
	noVaultToken(t, trace)

	mu.Lock()
	defer mu.Unlock()
	if string(objects[oid]) != mine {
		t.Fatalf("upload stored %q\n%s", objects[oid], trace)
	}
	if !reflect.DeepEqual(verified, []string{oid}) {
		t.Fatalf("verified %q", verified)
	}
	want := []string{
		"POST /o/r.git/info/lfs/objects/batch",
		"GET /o/r.git/info/lfs/" + links.object + storedOID,
		"POST /o/r.git/info/lfs/objects/batch",
		"PUT /o/r.git/info/lfs/" + links.object + oid + "/" + strconv.Itoa(len(mine)),
		"POST /o/r.git/info/lfs/" + links.verify,
	}
	if !links.size {
		want[3] = "PUT /o/r.git/info/lfs/" + links.object + oid
	}
	if !reflect.DeepEqual(seen, want) {
		t.Fatalf("the git host saw\n %q\nwant\n %q", seen, want)
	}
}

// otherShapes are batch answers with links on the git host that are not
// one of the LFS paths the proxy serves by itself, as other products
// write them. Each has a credential of the host's own.
var otherShapes = []struct{ name, download, upload, verify, auth string }{
	{"a path under info/lfs/objects", "/o/r.git/info/lfs/objects/basic/" + lfsTestOID, "/o/r.git/info/lfs/objects/basic/" + lfsTestOID, "/o/r.git/info/lfs/objects/basic/verify", ""},
	{"a storage path", "/storage/lfs/3/objects/" + lfsTestOID, "/storage/lfs/3/objects/" + lfsTestOID + "?part=1&sig=a%2Fb", "/storage/lfs/3/objects/" + lfsTestOID + "/verify", "RemoteAuth grant-1"},
	{"a REST path", "/rest/git-lfs/storage/PRJ/r/" + lfsTestOID + "?response-content-disposition=attachment%3B%20filename%3D%22a%20b.bin%22", "/rest/git-lfs/storage/PRJ/r/" + lfsTestOID, "", "JWT abc.def.ghi"},
	{"a path with escapes", "/My%20Project/_apis/lfs/a+b@c/" + lfsTestOID, "/My%20Project/_apis/lfs/a+b@c/" + lfsTestOID, "/My%20Project/_apis/lfs/verify", ""},
}

// otherShapeHost answers batches with the links of one shape and records
// every other request.
func otherShapeHost(t *testing.T, shape int, push string, extra map[string]any) (cfg *config, px *httptest.Server, actions map[string]lfsAction, seen *[]string) {
	t.Helper()
	sh := otherShapes[shape]
	var mu sync.Mutex
	seen = new([]string)
	cfg, px = lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/objects/batch") {
			out := map[string]any{}
			for name, link := range map[string]string{"download": sh.download, "upload": sh.upload, "verify": sh.verify} {
				if link == "" {
					continue
				}
				a := map[string]any{"href": "https://" + lfsTestHost + link, "header": map[string]string{"Authorization": sh.auth, "Cookie": "s=1", "X-Keep": "1"}}
				for k, v := range extra {
					a[k] = v
				}
				out[name] = a
			}
			lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{"oid": lfsTestOID, "size": 5, "actions": out}}})
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		*seen = append(*seen, r.Method+" "+r.Host+r.URL.RequestURI()+" "+r.Header.Get("Authorization")+" "+string(b))
		mu.Unlock()
		_, _ = io.WriteString(w, "hello")
	}, push, lfsTestHost)
	resp, body := lfsBatchAnswer(t, cfg, px)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d %s", resp.StatusCode, body)
	}
	noVaultToken(t, body)
	if sh.auth != "" && strings.Contains(body, sh.auth) || strings.Contains(body, "s=1") {
		t.Fatalf("the host's own credential reached the Mac: %s", body)
	}
	return cfg, px, parseLFSAnswer(t, body).Objects[0].Actions, seen
}

// send sends one request, with the local token or without.
func send(t *testing.T, method, link, token, body string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, link, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("X-CV-Token", token)
	}
	resp, got := noFollow(t, req)
	return resp.StatusCode, got
}

// A link on the git host that is not one of the LFS paths still works
// through the vault: it comes back with a ticket for that address and
// the method of its action, and the vault adds its token. The download
// is asked without the local token, upload and verify with it.
func TestLFSBatchLinksOfAnotherShape(t *testing.T) {
	for i, sh := range otherShapes {
		t.Run(sh.name, func(t *testing.T) {
			cfg, px, actions, seen := otherShapeHost(t, i, pushAllow, nil)
			local := cfg.store.local()
			free := strings.Replace(px.URL, "127.0.0.1", ticketHost, 1) + "/" + lfsTestHost
			var want []string
			for _, step := range []struct{ action, method, path, at, token, body string }{
				{"download", "GET", sh.download, free, "", ""},
				{"upload", "PUT", sh.upload, px.URL + "/" + lfsTestHost, local, "hello"},
				{"verify", "POST", sh.verify, px.URL + "/" + lfsTestHost, local, `{"oid":"x"}`},
			} {
				if step.path == "" {
					continue
				}
				a := actions[step.action]
				sep := "?"
				if strings.Contains(step.path, "?") {
					sep = "&"
				}
				if !strings.HasPrefix(a.Href, step.at+step.path+sep+ticketParam) {
					t.Fatalf("%s link %q, want %s%s with a ticket", step.action, a.Href, step.at, step.path)
				}
				if !reflect.DeepEqual(a.Header, map[string]string{"X-Keep": "1"}) {
					t.Fatalf("%s header %v", step.action, a.Header)
				}
				if code, got := send(t, step.method, a.Href, step.token, step.body); code != 200 || got != "hello" {
					t.Fatalf("%s: %d %s", step.action, code, got)
				}
				want = append(want, step.method+" "+lfsTestHost+step.path+" "+lfsTestAuth+" "+step.body)

				// The same address without its ticket, with the local token.
				plain := px.URL + "/" + lfsTestHost + step.path
				if code, got := send(t, step.method, plain, local, step.body); code != 403 || !strings.Contains(got, "only git smart-HTTP and LFS requests") {
					t.Errorf("%s without a ticket: %d %s", step.action, code, got)
				}
				// Upload and verify need the local token beside the ticket.
				if step.token != "" {
					if code, got := send(t, step.method, a.Href, "", step.body); code != 403 || !strings.Contains(got, "missing or wrong access token") {
						t.Errorf("%s without the local token: %d %s", step.action, code, got)
					}
				}
				for name, q := range map[string][2]string{
					"another method":   {map[string]string{"GET": "POST", "PUT": "GET", "POST": "PUT"}[step.method], a.Href},
					"another address":  {step.method, strings.Replace(a.Href, lfsTestOID[:8], "00000000", 1)},
					"a longer address": {step.method, strings.Replace(a.Href, sep+ticketParam, "/x"+sep+ticketParam, 1)},
					"another query":    {step.method, strings.Replace(a.Href, sep+ticketParam, sep+"x=1&"+ticketParam, 1)},
					"a later end":      {step.method, strings.Replace(a.Href, ticketParam+"1", ticketParam+"2", 1)},
				} {
					if q[1] == a.Href && q[0] == step.method {
						continue // the verify link of this shape has no object in it
					}
					code, got := send(t, q[0], q[1], local, step.body)
					if code == 200 || !strings.HasPrefix(got, "vault: ") && !strings.Contains(got, "access token") {
						t.Errorf("%s, %s: %d %s", step.action, name, code, got)
					}
				}
			}
			if !reflect.DeepEqual(*seen, want) {
				t.Fatalf("the git host saw\n %q\nwant\n %q", *seen, want)
			}
		})
	}
}

// The ticket of such a link ends when the git host says the action does,
// and after a day at the latest.
func TestLFSBatchLinkTicketEnds(t *testing.T) {
	end := func(href string) time.Duration {
		t.Helper()
		_, rest, _ := strings.Cut(href, ticketParam)
		until, _, _ := strings.Cut(rest, ".")
		n, err := strconv.ParseInt(until, 10, 64)
		if err != nil {
			t.Fatalf("no end in %q", href)
		}
		return time.Until(time.Unix(n, 0)).Round(time.Minute)
	}
	for _, tc := range []struct {
		name  string
		extra map[string]any
		want  time.Duration
	}{
		{"no end named", nil, ticketTime},
		{"expires_in", map[string]any{"expires_in": 600}, 10 * time.Minute},
		{"expires_in before expires_at", map[string]any{"expires_in": 600, "expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}, 10 * time.Minute},
		{"expires_at", map[string]any{"expires_at": time.Now().Add(time.Hour).Format(time.RFC3339)}, time.Hour},
		{"other letter case", map[string]any{"Expires_In": 600}, 10 * time.Minute},
		{"a long time", map[string]any{"expires_in": 30 * 24 * 3600}, ticketTime},
		{"a year far away", map[string]any{"expires_at": "9999-01-01T00:00:00Z"}, ticketTime},
		{"not a time", map[string]any{"expires_at": "soon", "expires_in": 0}, ticketTime},
	} {
		_, _, actions, _ := otherShapeHost(t, 0, pushAllow, tc.extra)
		for name, a := range actions {
			if got := end(a.Href); got != tc.want {
				t.Errorf("%s, %s: ends in %s, want %s", tc.name, name, got, tc.want)
			}
		}
	}

	// A link whose time is over is refused, and the git host is not asked.
	cfg, px, actions, seen := otherShapeHost(t, 0, pushAllow, map[string]any{"expires_at": time.Now().Add(-time.Minute).Format(time.RFC3339)})
	if code, got := send(t, "GET", actions["download"].Href, "", ""); code != 403 {
		t.Errorf("download after its end: %d %s", code, got)
	}
	if code, got := send(t, "PUT", actions["upload"].Href, cfg.store.local(), "hello"); code != 403 {
		t.Errorf("upload after its end: %d %s", code, got)
	}
	u, _ := url.Parse("https://" + lfsTestHost + otherShapes[0].upload)
	old := channel{addr: strings.TrimPrefix(px.URL, "http://"), host: lfsTestHost, local: cfg.store.local(), now: time.Now()}
	if code, _ := send(t, "PUT", old.signedLink(u, "PUT", time.Now().Add(time.Minute), false), cfg.store.local(), "hello"); code != 200 {
		t.Errorf("a link signed for a minute: %d", code)
	}
	if code, _ := send(t, "PUT", old.signedLink(u, "PUT", time.Now().Add(-time.Second), false), cfg.store.local(), "hello"); code != 403 {
		t.Errorf("a link signed until a second ago: %d", code)
	}
	if len(*seen) != 1 {
		t.Fatalf("the git host saw %q", *seen)
	}
}

// With pushing off no upload link of another shape is signed, and one
// signed while pushing was on stops working when it is turned off.
func TestLFSBatchLinkOfAnotherShapeAndPushOff(t *testing.T) {
	cfg, px, actions, seen := otherShapeHost(t, 0, pushDenied, nil)
	local := cfg.store.local()
	if up := actions["upload"].Href; strings.Contains(up, ticketParam) || !strings.HasPrefix(up, px.URL+"/"+lfsTestHost+"/") {
		t.Fatalf("upload link %q", up)
	}
	if code, got := send(t, "PUT", actions["upload"].Href, local, "hello"); code != 403 {
		t.Errorf("upload: %d %s", code, got)
	}
	if code, got := send(t, "GET", actions["download"].Href, "", ""); code != 200 {
		t.Errorf("download: %d %s", code, got)
	}
	// The download ticket is for GET: it does not upload, with or without
	// the local token.
	for _, token := range []string{"", local} {
		if code, got := send(t, "PUT", actions["download"].Href, token, "hello"); code != 403 {
			t.Errorf("PUT with the download ticket: %d %s", code, got)
		}
	}
	u, _ := url.Parse("https://" + lfsTestHost + otherShapes[0].upload)
	c := channel{addr: strings.TrimPrefix(px.URL, "http://"), host: lfsTestHost, local: local, now: time.Now()}
	if code, got := send(t, "PUT", c.signedLink(u, "PUT", time.Now().Add(time.Hour), false), local, "hello"); code != 403 || !strings.Contains(got, "pushing to "+lfsTestHost+" is turned off") {
		t.Errorf("an upload link from before: %d %s", code, got)
	}
	// A ticket never opens a git address, or one a client may read as
	// another: only the proxy's own rules do, the push switch included.
	for _, path := range []string{"/o/r.git/git-receive-pack", "/o/r.git/info/lfs/locks", "/a/%2e%2e/b", "/a/../b", "/a%2Fb", "/a%5Cb"} {
		u := &url.URL{Path: path}
		if p, err := url.PathUnescape(path); err == nil && p != path {
			u = &url.URL{Path: p, RawPath: path}
		}
		if code, got := send(t, "POST", c.signedLink(u, "POST", time.Now().Add(time.Hour), false), local, "{}"); code != 403 || !strings.HasPrefix(got, "vault: ") {
			t.Errorf("a signed link to %s: %d %s", path, code, got)
		}
	}
	if len(*seen) != 1 || !strings.HasPrefix((*seen)[0], "GET ") {
		t.Fatalf("the git host saw %q", *seen)
	}
}

// A link on the git host whose path a client may read as another path
// could end, behind the channel's address, at another host of the vault.
// The answer is refused.
func TestLFSBatchRefusesALinkThatCouldLeadElsewhere(t *testing.T) {
	const other = "other.example.invalid"
	object := "/o/r.git/info/lfs/objects/" + lfsTestOID
	for name, path := range map[string]string{
		"two dots":              "/../" + other + object,
		"two dots later":        "/o/r.git/../../" + other + object,
		"one dot":               "/./" + other + object,
		"encoded dots":          "/%2e%2e/" + other + object,
		"encoded dots, capital": "/%2E%2E/" + other + object,
		"half encoded dots":     "/.%2e/" + other + object,
		"encoded slash":         "/..%2f" + other + object,
		"encoded slash only":    "/o%2Fr.git/info/lfs/objects/" + lfsTestOID,
		"backslash":             `/..\` + other + object,
		"encoded backslash":     "/..%5c" + other + object,
		"dots in another shape": "/storage/../" + other + "/lfs/" + lfsTestOID,
	} {
		for _, action := range []string{"download", "upload", "verify", "_links"} {
			var hits []string
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/batch") {
					hits = append(hits, r.Method+" "+r.Host+r.URL.Path)
					return
				}
				w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
				_, _ = io.WriteString(w, `{"objects":[{"oid":"`+lfsTestOID+`","size":5,"actions":{"`+action+`":{"href":"https://`+lfsTestHost+strings.ReplaceAll(path, `\`, `\\`)+`"}}}]}`)
			}, pushAllow, lfsTestHost, other)
			resp, body := lfsBatchAnswer(t, cfg, px)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "vault: the Git LFS answer from "+lfsTestHost+" names an address on "+lfsTestHost+" that the vault cannot pass on safely") {
				t.Errorf("%s, %s: %d %s", name, action, resp.StatusCode, body)
			}
			if strings.Contains(body, other) || len(hits) != 0 {
				t.Errorf("%s, %s: answer %s, hosts asked %q", name, action, body, hits)
			}
		}
	}
	// The same paths on another host are that host's business.
	cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
		lfsJSON(w, 200, map[string]any{"objects": []any{map[string]any{"oid": lfsTestOID, "actions": map[string]any{"download": map[string]any{"href": "https://storage.example.net/a/../b%2Fc"}}}}})
	}, pushAllow, lfsTestHost)
	if resp, body := lfsBatchAnswer(t, cfg, px); resp.StatusCode != 200 || !strings.Contains(body, "https://storage.example.net/a/../b%2Fc") {
		t.Fatalf("%d %s", resp.StatusCode, body)
	}
}

// git-lfs reads the names of an action in any letter case, takes the
// last of a repeated name and joins repeated header objects. The proxy
// reads the answer the same way and writes it again, so a link or a
// credential cannot hide in a spelling the proxy does not look at.
func TestLFSBatchIsReadAsGitLFSReadsIt(t *testing.T) {
	object := "https://" + lfsTestHost + "/o/r.git/info/lfs/objects/" + lfsTestOID
	const own = "Basic b3RoZXI6Y3JlZGVudGlhbA=="
	escaped := strings.ReplaceAll(strings.Replace(lfsTestAuth, "B", `\u0042`, 1), "e", `\u0065`)
	action := func(fields string) string {
		return `{"objects":[{"oid":"` + lfsTestOID + `","size":5,"actions":{"download":{` + fields + `}}}]}`
	}
	cases := []struct {
		name, answer string
		// link: the download link goes through the channel.
		link   bool
		header map[string]string
	}{
		{"capital names", action(`"Href":"` + object + `","Header":{"Authorization":"` + own + `","Cookie":"s=1","X-Keep":"1"}`), true, map[string]string{"X-Keep": "1"}},
		{"all capitals", action(`"HREF":"` + object + `","HEADER":{"AUTHORIZATION":"` + own + `","X-Keep":"1"}`), true, map[string]string{"X-Keep": "1"}},
		{"the last link is on the git host", action(`"href":"https://storage.example.net/x","Href":"` + object + `","header":{"Authorization":"` + own + `"}`), true, map[string]string{}},
		{"the last link is the same name again", action(`"href":"https://storage.example.net/x","href":"` + object + `","header":{"Cookie":"s=1"}`), true, map[string]string{}},
		{"the last link is on another host", action(`"Href":"` + object + `","href":"https://storage.example.net/x","header":{"Authorization":"` + own + `"}`), false, map[string]string{"Authorization": own}},
		{"two headers, the first with the vault's token in escapes", action(`"href":"https://storage.example.net/x","header":{"Authorization":"` + escaped + `"},"header":{"X-Other":"y"}`), false, map[string]string{"X-Other": "y"}},
		{"two headers, the second with the vault's token", action(`"href":"https://storage.example.net/x","header":{"X-Other":"y"},"HEADER":{"authorization":"` + escaped + `"}`), false, map[string]string{"X-Other": "y"}},
		{"two headers on a link to the git host", action(`"href":"` + object + `","header":{"Authorization":"` + own + `"},"Header":{"Cookie":"s=1","X-Keep":"1"},"header":{"Proxy-Authorization":"` + own + `"}`), true, map[string]string{"X-Keep": "1"}},
		{"a repeated name elsewhere", `{"objects":[],"objects":[{"oid":"` + lfsTestOID + `","size":5,"actions":{"download":{"href":"` + object + `"}},"actions":{"download":{"Href":"` + object + `","header":{"Cookie":"s=1"}}}}]}`, true, map[string]string{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg, px := lfsProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
				_, _ = io.WriteString(w, tc.answer)
			}, pushAllow, lfsTestHost)
			resp, body := lfsBatchAnswer(t, cfg, px)
			if resp.StatusCode != 200 {
				t.Fatalf("status %d %s", resp.StatusCode, body)
			}
			noVaultToken(t, body)
			// What reaches the Mac names nothing twice, in any letter case.
			lower := strings.ToLower(body)
			for _, name := range []string{`"href"`, `"header"`, `"objects"`, `"actions"`} {
				if strings.Count(lower, name) > 1 {
					t.Fatalf("%s is there more than once: %s", name, body)
				}
			}
			got := parseLFSAnswer(t, body).Objects[0].Actions["download"]
			if got.Header == nil {
				got.Header = map[string]string{}
			}
			if !reflect.DeepEqual(got.Header, tc.header) {
				t.Errorf("header %v, want %v", got.Header, tc.header)
			}
			if tc.link {
				plainLink(t, px, got.Href)
			} else if got.Href != "https://storage.example.net/x" {
				t.Errorf("link %q", got.Href)
			}
		})
	}
}
