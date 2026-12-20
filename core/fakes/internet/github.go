//go:build fakes

package internet

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

const (
	gitSHA        = "0123456789abcdef0123456789abcdef01234567"
	gitCapUpload  = "thin-pack side-band side-band-64k ofs-delta shallow no-progress include-tag multi_ack_detailed no-done symref=HEAD:refs/heads/main agent=fake-internet"
	gitCapReceive = "report-status delete-refs ofs-delta side-band-64k quiet atomic symref=HEAD:refs/heads/main agent=fake-internet"
)

func (n *Internet) githubAPIHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /user", n.wrap(ServiceGitHub, n.githubUser))
	return mux
}

func (n *Internet) githubHandler() http.Handler {
	mux := http.NewServeMux()
	mux.Handle("POST /login/device/code", n.wrap(ServiceGitHub, n.githubDeviceCode))
	mux.Handle("POST /login/oauth/access_token", n.wrap(ServiceGitHub, n.githubAccessToken))
	mux.Handle("GET /{owner}/{repo}/info/refs", n.wrap(ServiceGitHub, n.githubInfoRefs))
	mux.Handle("POST /{owner}/{repo}/git-upload-pack", n.wrap(ServiceGitHub, n.githubUploadPack))
	mux.Handle("POST /{owner}/{repo}/git-receive-pack", n.wrap(ServiceGitHub, n.githubReceivePack))
	return mux
}

func (n *Internet) githubUser(w http.ResponseWriter, r *http.Request) {
	if !n.allow(w, r, ServiceGitHub, n.cfg.githubToken()) {
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"login":      GitHubLogin,
		"id":         1001,
		"name":       "Lab User",
		"email":      "lab@example.com",
		"avatar_url": "https://avatars.githubusercontent.com/u/1001",
	})
}

func (n *Internet) githubDeviceCode(w http.ResponseWriter, r *http.Request) {
	params, err := readParams(w, r)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", err.Error())
		return
	}
	if params["client_id"] == "" {
		writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", "client_id is required")
		return
	}
	n.github.begin(params["client_id"])
	writeJSON(w, http.StatusOK, map[string]any{
		"device_code":      GitHubDeviceCode,
		"user_code":        GitHubUserCode,
		"verification_uri": GitHubVerificationURL,
		"expires_in":       900,
		"interval":         5,
	})
}

func (n *Internet) githubAccessToken(w http.ResponseWriter, r *http.Request) {
	params, err := readParams(w, r)
	if err != nil {
		writeOAuthErr(w, http.StatusBadRequest, wantsJSON(r), "invalid_request", err.Error())
		return
	}
	jsonOK := wantsJSON(r)
	if params["client_id"] == "" || params["device_code"] == "" {
		writeOAuthErr(w, http.StatusOK, jsonOK, "invalid_request", "client_id and device_code are required")
		return
	}
	if params["grant_type"] != "" && params["grant_type"] != "urn:ietf:params:oauth:grant-type:device_code" {
		writeOAuthErr(w, http.StatusOK, jsonOK, "unsupported_grant_type", "unsupported grant_type")
		return
	}
	approved, known, _ := n.github.poll(params["device_code"], GitHubDeviceCode)
	if !known {
		writeOAuthErr(w, http.StatusOK, jsonOK, "expired_token", "device code expired")
		return
	}
	if !approved {
		writeOAuthErr(w, http.StatusOK, jsonOK, "authorization_pending", "The authorization request is still pending.")
		return
	}
	if jsonOK {
		writeJSON(w, http.StatusOK, map[string]string{
			"access_token": n.cfg.githubToken(),
			"token_type":   "bearer",
			"scope":        "repo",
		})
		return
	}
	writeForm(w, http.StatusOK, url.Values{
		"access_token": {n.cfg.githubToken()},
		"token_type":   {"bearer"},
		"scope":        {"repo"},
	})
}

func (n *Internet) githubInfoRefs(w http.ResponseWriter, r *http.Request) {
	if !gitRepoOK(r.PathValue("owner"), r.PathValue("repo")) {
		http.Error(w, "bad repository path", http.StatusBadRequest)
		return
	}
	if !n.gitAllowed(w, r) {
		return
	}
	service := strings.TrimSpace(r.URL.Query().Get("service"))
	var caps, ctype string
	switch service {
	case "git-upload-pack":
		caps, ctype = gitCapUpload, "application/x-git-upload-pack-advertisement"
	case "git-receive-pack":
		caps, ctype = gitCapReceive, "application/x-git-receive-pack-advertisement"
	default:
		http.Error(w, "unsupported service", http.StatusBadRequest)
		return
	}
	body := pkt("# service="+service+"\n") + "0000" +
		pkt(gitSHA+" HEAD\x00"+caps+"\n") +
		pkt(gitSHA+" refs/heads/main\n") +
		"0000"
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (n *Internet) githubUploadPack(w http.ResponseWriter, r *http.Request) {
	n.gitResult(w, r, "application/x-git-upload-pack-result", pkt("NAK\n"))
}

func (n *Internet) githubReceivePack(w http.ResponseWriter, r *http.Request) {
	body := pkt("unpack ok\n") + pkt("ok refs/heads/main\n") + "0000"
	n.gitResult(w, r, "application/x-git-receive-pack-result", body)
}

func (n *Internet) gitResult(w http.ResponseWriter, r *http.Request, ctype, body string) {
	if !gitRepoOK(r.PathValue("owner"), r.PathValue("repo")) {
		http.Error(w, "bad repository path", http.StatusBadRequest)
		return
	}
	drain(r)
	if !n.gitAllowed(w, r) {
		return
	}
	w.Header().Set("Content-Type", ctype)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(body))
}

func (n *Internet) gitAllowed(w http.ResponseWriter, r *http.Request) bool {
	if n.rejected(ServiceGitHub) || !tokenMatches(r, n.cfg.githubToken()) {
		writeGitUnauthorized(w)
		return false
	}
	return true
}

func gitRepoOK(owner, repo string) bool {
	if owner == "" || repo == "" || owner == "." || owner == ".." || repo == "." || repo == ".." {
		return false
	}
	if strings.Contains(owner, "/") || strings.Contains(repo, "/") {
		return false
	}
	return true
}

func pkt(s string) string {
	n := len(s) + 4
	if n > 65520 {
		return ""
	}
	return fmt.Sprintf("%04x%s", n, s)
}

func writeOAuthErr(w http.ResponseWriter, code int, asJSON bool, errCode, desc string) {
	if asJSON {
		writeJSON(w, code, map[string]string{
			"error":             errCode,
			"error_description": desc,
		})
		return
	}
	writeForm(w, code, url.Values{
		"error":             {errCode},
		"error_description": {desc},
	})
}
