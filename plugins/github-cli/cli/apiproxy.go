package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httputil"
	"strings"
	"sync"
	"time"
)

// The api channel lets gh on the Mac use this vault's GitHub sign-in. gh is
// pointed at the channel's socket with its http_unix_socket setting, so it
// sends plain HTTP over the socket with the real host in Host and a
// placeholder token from the exported hosts.yml. This proxy drops that
// placeholder (and any cookie), adds the vault's token, and forwards the
// request to GitHub over HTTPS through the vault's egress. While "gh in
// Terminal" is off it refuses everything (switch.go). The token never
// leaves the vault: a method GitHub's API does not use is refused before
// the token is read, and an answer that holds the token is not passed on.

// apiHosts are the hosts gh talks to. Anything else is refused.
var apiHosts = map[string]bool{
	"api.github.com":     true,
	"github.com":         true,
	"uploads.github.com": true,
}

// apiMethods are the methods GitHub's API and uploads use. Anything else
// (TRACE, CONNECT, a made-up one) is refused before the token is read.
var apiMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
}

// apiTokenTTL is how long the token read from gh is reused; sign-in,
// sign-out and switch clear it sooner.
const apiTokenTTL = time.Minute

type apiToken struct {
	mu   sync.Mutex
	tok  string
	when time.Time
	// gen counts the forgets. A token whose reading began before one may be
	// the previous sign-in's.
	gen int
}

func (t *apiToken) forget() {
	t.mu.Lock()
	t.tok = ""
	t.gen++
	t.mu.Unlock()
}

// kept returns the token to reuse, or "", and the generation to give to keep.
func (t *apiToken) kept() (tok string, gen int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tok != "" && time.Since(t.when) < apiTokenTTL {
		return t.tok, t.gen
	}
	return "", t.gen
}

// keep stores a token that was read since gen. It reports false, and stores
// nothing, when the sign-in changed meanwhile.
func (t *apiToken) keep(tok string, gen int) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if gen != t.gen {
		return false
	}
	t.tok, t.when = tok, time.Now()
	return true
}

func (d *daemon) apiTokenFor(ctx context.Context) (string, error) {
	for {
		tok, gen := d.apiTok.kept()
		if tok != "" {
			return tok, nil
		}
		tok, err := readToken(ctx, d.cfg, "github.com")
		if err != nil {
			return "", err
		}
		if d.apiTok.keep(tok, gen) {
			return tok, nil
		}
		// The sign-in changed while gh answered: ask it again.
	}
}

func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"message": msg})
}

// apiHandler is the proxy behind the api channel.
func (d *daemon) apiHandler() http.Handler {
	transport := http.DefaultTransport
	if d.cfg.HTTP != nil && d.cfg.HTTP.Transport != nil {
		transport = d.cfg.HTTP.Transport
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !d.mac.isOn(r.Context()) {
			apiError(w, http.StatusForbidden, "credential-vault: gh in Terminal is switched off for vault "+d.cfg.Vault+". Switch it on in its GitHub CLI tab.")
			return
		}
		host := strings.ToLower(r.Host)
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		if !apiHosts[host] {
			apiError(w, http.StatusForbidden, "credential-vault: "+host+" is not a GitHub host this vault serves")
			return
		}
		if !apiMethods[r.Method] {
			apiError(w, http.StatusMethodNotAllowed, "credential-vault: method not allowed")
			return
		}
		tok, err := d.apiTokenFor(r.Context())
		if err != nil || tok == "" {
			apiError(w, http.StatusUnauthorized, "credential-vault: not signed in to GitHub in vault "+d.cfg.Vault+". Sign in from its GitHub CLI tab.")
			return
		}
		added := newEchoTokens(tok)
		rp := &httputil.ReverseProxy{
			Rewrite: func(pr *httputil.ProxyRequest) {
				pr.Out.URL.Scheme = "https"
				pr.Out.URL.Host = host
				pr.Out.Host = host
				for _, h := range []string{"Authorization", "Cookie", "Proxy-Authorization", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
					pr.Out.Header.Del(h)
				}
				pr.Out.Header.Set("Authorization", "token "+tok)
				// The vault's transport asks for gzip and undoes it, so the
				// answer can be read here.
				pr.Out.Header.Del("Accept-Encoding")
			},
			Transport:     transport,
			FlushInterval: -1,
			ModifyResponse: func(resp *http.Response) error {
				resp.Header.Del("Set-Cookie")
				return checkEcho(resp, added)
			},
			ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
				var refusal echoError
				if errors.As(err, &refusal) {
					apiError(w, http.StatusBadGateway, "credential-vault: the answer from "+host+" "+string(refusal)+", so it was not passed on")
					return
				}
				apiError(w, http.StatusBadGateway, "credential-vault: GitHub could not be reached from vault "+d.cfg.Vault+": "+redact(err.Error()))
			},
		}
		rp.ServeHTTP(echoWriter{w, added}, r)
	})
}

// serveAPI serves the proxy on ln until ctx ends.
func serveAPI(ctx context.Context, ln net.Listener, d *daemon) error {
	srv := &http.Server{Handler: d.apiHandler(), ReadHeaderTimeout: 30 * time.Second}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}
