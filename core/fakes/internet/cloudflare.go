//go:build fakes

package internet

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

// cloudflareHandler is as much of Cloudflare's API as wrangler needs to say
// who it is and to deploy one Worker with files.
func (n *Internet) cloudflareHandler() http.Handler {
	mux := http.NewServeMux()
	const api, acc = "/client/v4", "/client/v4/accounts/" + CloudflareAccountID
	handle := func(pattern string, tokens []string, result any) {
		mux.Handle(pattern, n.wrap(ServiceCloudflare, func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			for _, t := range tokens {
				if !n.rejected(ServiceCloudflare) && tokenMatches(r, t) {
					cloudflareOK(w, result)
					return
				}
			}
			cloudflareError(w, http.StatusUnauthorized, 1000, "Invalid API Token")
		}))
	}
	user, either := []string{DefaultCloudflareToken}, []string{DefaultCloudflareToken, CloudflareAccountToken}
	upload := []string{CloudflareUploadToken}
	verified := map[string]string{"id": "token-lab", "status": "active", "expires_on": "2030-01-02T00:00:00Z"}
	account := map[string]string{"id": CloudflareAccountID, "name": CloudflareAccountName}

	handle("GET "+api+"/user/tokens/verify", user, verified)
	handle("GET "+acc+"/tokens/verify", []string{CloudflareAccountToken}, verified)
	handle("GET "+api+"/user", user, map[string]string{"id": "user-lab", "email": "lab@example.com"})
	handle("GET "+api+"/accounts", either, []any{account})
	handle("GET "+api+"/memberships", user, []any{map[string]any{"id": "member-lab", "account": account}})

	worker := map[string]any{"id": "lab", "startup_time_ms": 1, "entry_point": "w.js", "deployment_id": "deploy-lab",
		"handlers": []string{"fetch"}, "has_preview": false, "tag": "tag-lab", "etag": "etag-lab"}
	handle("PUT "+acc+"/workers/scripts/{name}", either, worker)
	handle("GET "+acc+"/workers/workers/{name}", either, map[string]any{"id": "worker-lab", "name": "lab",
		"subdomain": map[string]bool{"enabled": true, "previews_enabled": true}})
	handle("GET "+acc+"/workers/subdomain", either, map[string]string{"subdomain": "lab"})
	enabled := map[string]bool{"enabled": true, "previews_enabled": true}
	handle("GET "+acc+"/workers/scripts/{name}/subdomain", either, enabled)
	handle("POST "+acc+"/workers/scripts/{name}/subdomain", either, enabled)
	mux.Handle("POST "+acc+"/workers/scripts/{name}/assets-upload-session", n.wrap(ServiceCloudflare, func(w http.ResponseWriter, r *http.Request) {
		if !tokenMatches(r, DefaultCloudflareToken) && !tokenMatches(r, CloudflareAccountToken) {
			cloudflareError(w, http.StatusUnauthorized, 10000, "Authentication error")
			return
		}
		var in struct {
			Manifest map[string]struct {
				Hash string `json:"hash"`
			} `json:"manifest"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		hashes := []string{}
		for _, f := range in.Manifest {
			hashes = append(hashes, f.Hash)
		}
		cloudflareOK(w, map[string]any{"jwt": CloudflareUploadToken, "buckets": [][]string{hashes}})
	}))
	// The files themselves: only the upload's own token is good here.
	handle("POST "+acc+"/workers/assets/upload", upload, map[string]string{"jwt": CloudflareUploadToken})
	// Anything else is not there yet: a Worker that was never deployed.
	mux.Handle("/", n.wrap(ServiceCloudflare, func(w http.ResponseWriter, r *http.Request) {
		code := 7003
		if strings.Contains(r.URL.Path, "/workers/") {
			code = 10090
		}
		cloudflareError(w, http.StatusNotFound, code, "not found: "+r.Method+" "+r.URL.Path)
	}))
	return mux
}

func cloudflareOK(w http.ResponseWriter, result any) {
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "errors": []any{}, "messages": []any{}, "result": result,
		"result_info": map[string]int{"page": 1, "per_page": 50, "count": 1, "total_count": 1, "total_pages": 1}})
}

func cloudflareError(w http.ResponseWriter, status, code int, msg string) {
	writeJSON(w, status, map[string]any{"success": false, "messages": []any{}, "result": nil,
		"errors": []any{map[string]any{"code": code, "message": msg}}})
}
