//go:build fakes

package internet

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"
)

func TestGitHubUserAndReject(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	tests := []struct {
		name  string
		token string
		hdr   map[string]string
		want  int
	}{
		{"bearer", DefaultGitHubToken, nil, http.StatusOK},
		{"token scheme", "", map[string]string{"Authorization": "token " + DefaultGitHubToken}, http.StatusOK},
		{"basic", "", map[string]string{"Authorization": basicAuth("x-access-token", DefaultGitHubToken)}, http.StatusOK},
		{"wrong bearer", "nope", nil, http.StatusUnauthorized},
		{"empty", "", nil, http.StatusUnauthorized},
		{"garbage", "", map[string]string{"Authorization": "nope"}, http.StatusUnauthorized},
		{"bad basic", "", map[string]string{"Authorization": "Basic !!!"}, http.StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, hdr, body := doReq(t, c, http.MethodGet, "https://api.github.com/user", tt.token, "", tt.hdr)
			if code != tt.want {
				t.Fatalf("status %d, body %s", code, body)
			}
			if tt.want == http.StatusOK {
				var user struct {
					Login string `json:"login"`
					ID    int    `json:"id"`
				}
				if err := json.Unmarshal(body, &user); err != nil {
					t.Fatal(err)
				}
				if user.Login != GitHubLogin || user.ID != 1001 {
					t.Fatalf("user %+v", user)
				}
				return
			}
			if !strings.Contains(string(body), "Bad credentials") {
				t.Fatalf("body %s", body)
			}
			if !strings.Contains(hdr.Get("WWW-Authenticate"), "Bearer") {
				t.Fatalf("www-authenticate %q", hdr.Get("WWW-Authenticate"))
			}
		})
	}

	if err := n.SetRejectTokens(ServiceGitHub, true); err != nil {
		t.Fatal(err)
	}
	code, _, body := doReq(t, c, http.MethodGet, "https://api.github.com/user", DefaultGitHubToken, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("reject switch status %d body %s", code, body)
	}
	if err := n.SetRejectTokens(ServiceGitHub, false); err != nil {
		t.Fatal(err)
	}
	code, _, _ = doReq(t, c, http.MethodGet, "https://api.github.com/user", DefaultGitHubToken, "", nil)
	if code != http.StatusOK {
		t.Fatalf("after clearing reject: %d", code)
	}
}

func TestGitHubCustomToken(t *testing.T) {
	t.Parallel()
	n := startCfg(t, Config{GitHubToken: "custom-gh"})
	c := n.Client()
	code, _, _ := doReq(t, c, http.MethodGet, "https://api.github.com/user", DefaultGitHubToken, "", nil)
	if code != http.StatusUnauthorized {
		t.Fatalf("default token status %d", code)
	}
	code, _, body := doReq(t, c, http.MethodGet, "https://api.github.com/user", "custom-gh", "", nil)
	if code != http.StatusOK || !strings.Contains(string(body), GitHubLogin) {
		t.Fatalf("custom token status %d body %s", code, body)
	}
}

func TestGitHubDeviceFlow(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	form := "client_id=lab-client&scope=repo"
	jsonHdr := map[string]string{"Accept": "application/json", "Content-Type": "application/x-www-form-urlencoded"}

	code, _, body := doReq(t, c, http.MethodPost, "https://github.com/login/device/code", "", form, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if code != http.StatusOK {
		t.Fatalf("device code status %d body %s", code, body)
	}
	var dev struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
	}
	if err := json.Unmarshal(body, &dev); err != nil {
		t.Fatal(err)
	}
	if dev.DeviceCode != GitHubDeviceCode || dev.UserCode != GitHubUserCode || dev.VerificationURI != GitHubVerificationURL || dev.ExpiresIn != 900 || dev.Interval != 5 {
		t.Fatalf("device response %+v", dev)
	}

	poll := "client_id=lab-client&device_code=" + GitHubDeviceCode + "&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code"
	code, _, body = doReq(t, c, http.MethodPost, "https://github.com/login/oauth/access_token", "", poll, jsonHdr)
	assertOAuthErr(t, code, body, http.StatusOK, "authorization_pending")

	if err := n.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	code, _, body = doReq(t, c, http.MethodPost, "https://github.com/login/oauth/access_token", "", poll, jsonHdr)
	if code != http.StatusOK {
		t.Fatalf("success status %d body %s", code, body)
	}
	var tok struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		Error       string `json:"error"`
	}
	if err := json.Unmarshal(body, &tok); err != nil {
		t.Fatal(err)
	}
	if tok.Error != "" || tok.AccessToken != DefaultGitHubToken || tok.TokenType != "bearer" {
		t.Fatalf("token response %+v", tok)
	}

	// A new code request returns the flow to pending.
	code, _, _ = doReq(t, c, http.MethodPost, "https://github.com/login/device/code", "", form, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if code != http.StatusOK {
		t.Fatalf("second code status %d", code)
	}
	code, _, body = doReq(t, c, http.MethodPost, "https://github.com/login/oauth/access_token", "", poll, jsonHdr)
	assertOAuthErr(t, code, body, http.StatusOK, "authorization_pending")

	// Form body when the client does not ask for JSON.
	if err := n.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	code, hdr, body := doReq(t, c, http.MethodPost, "https://github.com/login/oauth/access_token", "", poll, map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	if code != http.StatusOK {
		t.Fatalf("form status %d body %s", code, body)
	}
	if !strings.Contains(hdr.Get("Content-Type"), "application/x-www-form-urlencoded") {
		t.Fatalf("content-type %s", hdr.Get("Content-Type"))
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		t.Fatal(err)
	}
	if vals.Get("access_token") != DefaultGitHubToken {
		t.Fatalf("form token %q", vals.Get("access_token"))
	}

	code, _, body = doReq(t, c, http.MethodPost, "https://github.com/login/oauth/access_token", "", "client_id=lab-client&device_code=nope&grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code", jsonHdr)
	assertOAuthErr(t, code, body, http.StatusOK, "expired_token")

	code, _, body = doReq(t, c, http.MethodPost, "https://github.com/login/device/code", "", "", map[string]string{"Content-Type": "application/x-www-form-urlencoded"})
	assertOAuthErr(t, code, body, http.StatusBadRequest, "invalid_request")

	code, _, _ = doReq(t, c, http.MethodGet, "https://github.com/login/device/code", "", "", nil)
	if code != http.StatusMethodNotAllowed {
		t.Fatalf("GET device code status %d", code)
	}
}

func TestGitSmartHTTP(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	basic := map[string]string{"Authorization": basicAuth("x-access-token", DefaultGitHubToken)}
	tests := []struct {
		name   string
		method string
		path   string
		hdr    map[string]string
		want   int
		ctype  string
		snip   string
	}{
		{"upload refs", http.MethodGet, "/acme/widgets.git/info/refs?service=git-upload-pack", basic, http.StatusOK, "application/x-git-upload-pack-advertisement", "service=git-upload-pack"},
		{"receive refs", http.MethodGet, "/acme/widgets/info/refs?service=git-receive-pack", basic, http.StatusOK, "application/x-git-receive-pack-advertisement", "service=git-receive-pack"},
		{"upload post", http.MethodPost, "/acme/widgets.git/git-upload-pack", basic, http.StatusOK, "application/x-git-upload-pack-result", "NAK\n"},
		{"receive post", http.MethodPost, "/acme/widgets.git/git-receive-pack", basic, http.StatusOK, "application/x-git-receive-pack-result", "unpack ok\n"},
		{"no auth", http.MethodGet, "/acme/widgets.git/info/refs?service=git-upload-pack", nil, http.StatusUnauthorized, "text/plain", "unauthorized"},
		{"wrong token", http.MethodGet, "/acme/widgets.git/info/refs?service=git-upload-pack", map[string]string{"Authorization": basicAuth("git", "wrong")}, http.StatusUnauthorized, "text/plain", "unauthorized"},
		{"bad service", http.MethodGet, "/acme/widgets.git/info/refs?service=git-daemon", basic, http.StatusBadRequest, "text/plain", "unsupported service"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			bodyIn := ""
			if tt.method == http.MethodPost {
				bodyIn = "0000"
			}
			code, hdr, body := doReq(t, c, tt.method, "https://github.com"+tt.path, "", bodyIn, tt.hdr)
			if code != tt.want {
				t.Fatalf("status %d body %s", code, body)
			}
			if tt.ctype != "" && !strings.Contains(hdr.Get("Content-Type"), tt.ctype) {
				t.Fatalf("content-type %q", hdr.Get("Content-Type"))
			}
			if tt.snip != "" && !strings.Contains(string(body), tt.snip) {
				t.Fatalf("body %q", body)
			}
			if tt.want == http.StatusOK && strings.Contains(tt.path, "info/refs") {
				walkAdvertisement(t, string(body))
			}
			if code == http.StatusUnauthorized && !strings.Contains(hdr.Get("WWW-Authenticate"), "Basic") {
				t.Fatalf("www-authenticate %q", hdr.Get("WWW-Authenticate"))
			}
		})
	}

	if err := n.SetRejectTokens(ServiceAll, true); err != nil {
		t.Fatal(err)
	}
	code, _, body := doReq(t, c, http.MethodGet, "https://github.com/acme/widgets.git/info/refs?service=git-upload-pack", "", "", basic)
	if code != http.StatusUnauthorized {
		t.Fatalf("reject status %d body %s", code, body)
	}
}

func assertOAuthErr(t *testing.T, code int, body []byte, wantCode int, wantErr string) {
	t.Helper()
	if code != wantCode {
		t.Fatalf("status %d body %s", code, body)
	}
	var resp struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		t.Fatalf("body %s: %v", body, err)
	}
	if resp.Error != wantErr {
		t.Fatalf("error %q, want %s", resp.Error, wantErr)
	}
}

func basicAuth(user, pass string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass))
}

func TestGitRepoPath(t *testing.T) {
	tests := []struct {
		owner, repo string
		ok          bool
	}{
		{"acme", "widgets.git", true},
		{"acme", "widgets", true},
		{"..", "widgets", false},
		{"acme", "..", false},
		{".", "widgets", false},
		{"", "widgets", false},
		{"acme", "", false},
	}
	for _, tt := range tests {
		if got := gitRepoOK(tt.owner, tt.repo); got != tt.ok {
			t.Errorf("gitRepoOK(%q, %q) = %v", tt.owner, tt.repo, got)
		}
	}
}

func walkAdvertisement(t *testing.T, body string) {
	t.Helper()
	rest := body
	var payloads []string
	flushes := 0
	for rest != "" && flushes < 2 {
		payload, next, flush := readPkt(t, rest)
		rest = next
		if flush {
			flushes++
			continue
		}
		payloads = append(payloads, payload)
	}
	if flushes != 2 || len(payloads) < 2 {
		t.Fatalf("pkts %q flushes %d", payloads, flushes)
	}
	if !strings.Contains(payloads[0], "# service=git-") {
		t.Fatalf("first pkt %q", payloads[0])
	}
	if !strings.Contains(payloads[1], gitSHA) || !strings.Contains(payloads[1], "HEAD") {
		t.Fatalf("head pkt %q", payloads[1])
	}
}

func readPkt(t *testing.T, s string) (payload, rest string, flush bool) {
	t.Helper()
	if len(s) < 4 {
		t.Fatalf("short pkt-line %q", s)
	}
	n, err := strconv.ParseUint(s[:4], 16, 32)
	if err != nil {
		t.Fatalf("pkt length: %v", err)
	}
	if n == 0 {
		return "", s[4:], true
	}
	if n < 4 || int(n) > len(s) {
		t.Fatalf("pkt length %d in %q", n, s)
	}
	return s[4:n], s[n:], false
}
