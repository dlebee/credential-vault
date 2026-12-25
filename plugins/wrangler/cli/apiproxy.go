package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"time"
)

// The api channel lets wrangler on the computer use this vault's sign-in.
// wrangler sends every API call to the channel's address, with a placeholder
// as its token. This proxy puts the vault's access token where the placeholder is,
// renewed when needed, and sends the call to Cloudflare through the vault's egress.
//
// Uploads of files carry a short-lived token that Cloudflare gave wrangler for
// that upload. Any credential that is not the placeholder goes on as it is.

const (
	apiPath    = "/client/v4/"
	verifyPath = apiPath + "user/tokens/verify"
)

// apiError answers in the shape of Cloudflare's API: wrangler shows only that.
func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false, "result": nil, "messages": []any{},
		"errors": []any{map[string]any{"code": code, "message": "credential-vault: " + msg}},
	})
}

func (d *daemon) apiHandler() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "https", "api.cloudflare.com", "api.cloudflare.com"
			for _, h := range []string{"Cookie", "Proxy-Authorization", "X-Auth-Key", "X-Auth-Email", "X-Auth-User-Service-Key", "Forwarded"} {
				pr.Out.Header.Del(h)
			}
		},
		Transport:     d.upstream,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			apiError(w, http.StatusBadGateway, "Cloudflare could not be reached from vault "+d.vault)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A web page that got its own name to lead here is not wrangler.
		if host, _, err := net.SplitHostPort(r.Host); err != nil || (host != "127.0.0.1" && host != "localhost") {
			apiError(w, http.StatusForbidden, "this address is only for wrangler on this computer")
			return
		}
		if !strings.HasPrefix(r.URL.Path, apiPath) || strings.Contains(r.URL.Path, "/../") {
			apiError(w, http.StatusNotFound, "this is not an address of Cloudflare's API")
			return
		}
		scheme, sent, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if sent == "" || !strings.EqualFold(scheme, "Bearer") {
			apiError(w, http.StatusUnauthorized, "the request has no token")
			return
		}
		hold, err := d.placeholder()
		if err != nil {
			apiError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if subtle.ConstantTimeCompare([]byte(sent), []byte(hold)) == 1 {
			tok, err := d.accessToken(r.Context(), "")
			switch {
			case errors.Is(err, errUnreachable):
				apiError(w, http.StatusBadGateway, "Cloudflare could not be reached from vault "+d.vault)
				return
			case errors.Is(err, errEnded), errors.Is(err, errRejected), err == nil && tok == "":
				apiError(w, http.StatusUnauthorized, "not signed in to Cloudflare in vault "+d.vault+". Sign in from its Wrangler tab")
				return
			case err != nil:
				apiError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if r.URL.Path == verifyPath {
				// wrangler asks this about any token from the environment.
				// Cloudflare answers it for API tokens only.
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":true,"errors":[],"messages":[],"result":{"id":"credential-vault","status":"active"}}`)
				return
			}
			r.Header.Set("Authorization", "Bearer "+tok)
		} else if strings.HasPrefix(sent, "cv-vault-") {
			apiError(w, http.StatusUnauthorized, "this terminal has an old address for the vault. Open a new one")
			return
		}
		proxy.ServeHTTP(w, r)
	})
}

// serveAPI serves the proxy on ln until ctx ends.
func (d *daemon) serveAPI(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: d.apiHandler(), ReadHeaderTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}
