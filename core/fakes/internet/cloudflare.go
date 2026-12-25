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
	user := []string{DefaultCloudflareToken}
	upload := []string{CloudflareUploadToken}
	account := map[string]string{"id": CloudflareAccountID, "name": CloudflareAccountName}

	// The address is for API tokens: a sign-in's access token is not one.
	handle("GET "+api+"/user/tokens/verify", nil, nil)
	handle("GET "+api+"/user", user, map[string]string{"id": "user-lab", "email": CloudflareEmail})
	handle("GET "+api+"/accounts", user, []any{account})
	handle("GET "+api+"/memberships", user, []any{map[string]any{"id": "member-lab", "account": account}})

	worker := map[string]any{"id": "lab", "startup_time_ms": 1, "entry_point": "w.js", "deployment_id": "deploy-lab",
		"handlers": []string{"fetch"}, "has_preview": false, "tag": "tag-lab", "etag": "etag-lab"}
	handle("PUT "+acc+"/workers/scripts/{name}", user, worker)
	handle("GET "+acc+"/workers/workers/{name}", user, map[string]any{"id": "worker-lab", "name": "lab",
		"subdomain": map[string]bool{"enabled": true, "previews_enabled": true}})
	handle("GET "+acc+"/workers/subdomain", user, map[string]string{"subdomain": "lab"})
	enabled := map[string]bool{"enabled": true, "previews_enabled": true}
	handle("GET "+acc+"/workers/scripts/{name}/subdomain", user, enabled)
	handle("POST "+acc+"/workers/scripts/{name}/subdomain", user, enabled)
	mux.Handle("POST "+acc+"/workers/scripts/{name}/assets-upload-session", n.wrap(ServiceCloudflare, func(w http.ResponseWriter, r *http.Request) {
		if !tokenMatches(r, DefaultCloudflareToken) {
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

// cloudflareSignInHandler is dash.cloudflare.com's OAuth device flow, as
// wrangler login --device uses it.
func (n *Internet) cloudflareSignInHandler() http.Handler {
	mux := http.NewServeMux()
	post := func(path string, f func(http.ResponseWriter, map[string]string)) {
		mux.Handle("POST "+path, n.wrap(ServiceCloudflare, func(w http.ResponseWriter, r *http.Request) {
			params, err := readParams(w, r)
			if err != nil || params["client_id"] == "" {
				writeOAuthErr(w, http.StatusBadRequest, true, "invalid_request", "client_id is required")
				return
			}
			f(w, params)
		}))
	}
	post("/oauth2/device/auth", func(w http.ResponseWriter, p map[string]string) {
		if !strings.Contains(" "+p["scope"]+" ", " offline_access ") {
			writeOAuthErr(w, http.StatusBadRequest, true, "invalid_scope", "no offline_access")
			return
		}
		n.cloudflare.begin(p["client_id"])
		writeJSON(w, http.StatusOK, map[string]any{"device_code": CloudflareDeviceCode, "user_code": CloudflareUserCode,
			"verification_uri": CloudflareVerificationURL, "verification_uri_complete": CloudflareVerificationURL + "?user_code=" + CloudflareUserCode,
			"expires_in": 300, "interval": 1})
	})
	post("/oauth2/token", func(w http.ResponseWriter, p map[string]string) {
		if p["grant_type"] == "refresh_token" {
			if p["refresh_token"] != CloudflareRefreshToken {
				writeOAuthErr(w, http.StatusBadRequest, true, "invalid_grant", "the refresh token is not valid")
				return
			}
		} else if approved, known, _ := n.cloudflare.poll(p["device_code"], CloudflareDeviceCode); !known {
			writeOAuthErr(w, http.StatusBadRequest, true, "invalid_grant", "unknown device code")
			return
		} else if !approved {
			writeOAuthErr(w, http.StatusBadRequest, true, "authorization_pending", "The authorization request is still pending.")
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"access_token": DefaultCloudflareToken, "refresh_token": CloudflareRefreshToken,
			"expires_in": 3600, "token_type": "bearer"})
	})
	post("/oauth2/revoke", func(w http.ResponseWriter, _ map[string]string) { w.WriteHeader(http.StatusOK) })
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
