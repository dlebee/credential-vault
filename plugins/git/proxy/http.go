package main

import (
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

var gitPathRE = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/(info/refs|git-upload-pack|git-receive-pack|info/lfs/objects/batch|info/lfs/objects/[0-9a-f]{64}(?:/[0-9]+)?|gitlab-lfs/objects/[0-9a-f]{64}(?:/[0-9]+)?|info/lfs/verify|info/lfs/locks(?:/[A-Za-z0-9/_-]*)?)$`)
var pathHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$`)

type decision struct {
	Host   string
	Entry  Host
	Sub    string
	Kind   string
	Push   bool
	Code   int
	Reason string
}

func gitHandler(cfg *config) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		serveGit(w, r, cfg)
	})
}

func serveGit(w http.ResponseWriter, r *http.Request, cfg *config) {
	if !loopbackHostRE.MatchString(r.Host) {
		text(w, http.StatusBadRequest, "vault: bad Host header: the vault's git address is 127.0.0.1")
		return
	}
	local, now := cfg.store.local(), time.Now()
	// ticket: a download without the local token, on a link the proxy made.
	query, ticket := ticketQuery(r, local, now)
	if ticket {
		r = r.Clone(r.Context())
		r.URL.RawQuery = query
		ticket = len(r.Header.Values("X-CV-Token")) == 0
	}
	if !ticket && !localTokenOK(r.Header.Get("X-CV-Token"), local) {
		text(w, http.StatusForbidden, "credential-vault: missing or wrong access token")
		return
	}
	hosts := effectiveHosts(r.Context(), cfg)
	d := decide(r.Method, r.URL.Path, r.URL.Query().Get("service"), hosts)
	if d.Code != 0 {
		text(w, d.Code, d.Reason)
		return
	}
	if ticket && !isLFSObject(d.Kind) {
		text(w, http.StatusForbidden, "credential-vault: missing or wrong access token")
		return
	}
	// Only its body says whether a batch asks for downloads or uploads.
	if d.Kind == lfsBatchKind && d.Entry.Push != pushAllow {
		if code, msg := downloadsOnly(r, d.Host); code != 0 {
			text(w, code, msg)
			return
		}
	}
	token, bearer, user, err := hostToken(r.Context(), cfg, d.Entry, d.Host)
	if err != nil || token == "" {
		msg := "no token for " + d.Host + ": sign in inside the vault"
		if err != nil {
			msg = err.Error()
		}
		text(w, http.StatusServiceUnavailable, "vault: "+msg)
		return
	}
	target, err := url.Parse("https://" + d.Host)
	if err != nil {
		text(w, http.StatusServiceUnavailable, "vault: bad host "+d.Host)
		return
	}
	kind := d.Kind
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+token))
	if bearer {
		auth = "Bearer " + token
	}
	// Redirects and the links of a batch answer that lead to the git host
	// are sent back to the address this request came in on.
	came := channel{addr: r.Host, host: d.Host, local: local, now: now}
	added := newSent(d.Host, user, token, auth)
	var batch *lfsBatch
	if kind == lfsBatchKind {
		batch = &lfsBatch{sent: added, channel: came}
	}
	tr := http.DefaultTransport
	if cfg.client != nil && cfg.client.Transport != nil {
		tr = cfg.client.Transport
	}
	rp := &httputil.ReverseProxy{
		Transport:     tr,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = d.Sub
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Cv-Token", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
				pr.Out.Header.Del(k)
			}
			pr.Out.Header.Set("Authorization", auth)
			// The transport asks for gzip itself and undoes it, so every
			// answer is checked as plain bytes.
			pr.Out.Header.Del("Accept-Encoding")
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			// No answer that holds the token the proxy added goes to the
			// Mac, whatever the path and the status.
			if added.inHeader(resp.Header) || added.inHeader(resp.Trailer) {
				added.refuseAnswer(resp)
				return nil
			}
			// An encoding the transport did not undo cannot be searched.
			if enc := resp.Header.Get("Content-Encoding"); enc != "" && !strings.EqualFold(enc, "identity") {
				added.refuse(resp, "the answer from "+d.Host+" is compressed in a way the vault cannot read, so it was not passed on: ask the host's administrator")
				return nil
			}
			if resp.StatusCode == http.StatusUnauthorized {
				cfg.providers.forget(d.Host)
				resp.Header.Del("WWW-Authenticate")
				resp.Header.Del("Lfs-Authenticate")
				resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
				msg := "vault: " + d.Host + " rejected the vault's token (expired or revoked?): sign in again inside the vault\n"
				_ = resp.Body.Close()
				resp.Body = io.NopCloser(strings.NewReader(msg))
				resp.ContentLength = int64(len(msg))
				resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
				resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
				return nil
			}
			if came.redirect(resp, r.Method, d, hosts, ticket) {
				return nil
			}
			if batch != nil {
				batch.filter(resp)
				return nil
			}
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return nil
			}
			added.checkBody(resp)
			if resp.Body != nil && resp.Body != http.NoBody {
				resp.Body = &trailerCheck{ReadCloser: resp.Body, resp: resp, c: added}
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			text(w, http.StatusBadGateway, "vault: cannot reach "+d.Host+": "+err.Error())
		},
	}
	rp.ServeHTTP(finalOnly{w}, r)
}

func decide(method, path, service string, hosts []Host) decision {
	rest, _ := strings.CutPrefix(path, "/")
	key, sub, _ := strings.Cut(rest, "/")
	d := decision{Host: strings.ToLower(key), Sub: "/" + sub}
	if !pathHostRE.MatchString(d.Host) {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+key+" is not a git host in this vault"
		return d
	}
	h, ok := lookupHost(hosts, d.Host)
	if !ok {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+d.Host+" is not a git host in this vault"
		return d
	}
	if h.Off {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+d.Host+" is turned off on Git's Hosts tab"
		return d
	}
	d.Entry = h
	m := gitPathRE.FindStringSubmatch(d.Sub)
	if m == nil || strings.Contains(d.Sub, "..") {
		d.Code, d.Reason = http.StatusForbidden, "vault: only git smart-HTTP and LFS requests go through the vault"
		return d
	}
	d.Kind = m[1]
	switch {
	case d.Kind == "info/refs" && service != "git-upload-pack" && service != "git-receive-pack":
		d.Code, d.Reason = http.StatusForbidden, "vault: dumb HTTP is not supported"
		return d
	case !methodAllowed(d.Kind, method):
		d.Code, d.Reason = http.StatusMethodNotAllowed, "vault: method not allowed"
		return d
	}
	// An LFS object is uploaded with PUT, on the LFS path or on the path
	// GitLab names in its batch answers.
	lfsObject := isLFSObject(d.Kind)
	// Taking or releasing a lock changes the repository's locks for everyone.
	// Listing them (GET) does not, and git-lfs asks locks/verify itself.
	lfsLock := method == http.MethodPost && strings.HasPrefix(d.Kind, "info/lfs/locks") && d.Kind != "info/lfs/locks/verify"
	d.Push = service == "git-receive-pack" || d.Kind == "git-receive-pack" || (lfsObject && method == http.MethodPut) || lfsLock
	if d.Push && h.Push != pushAllow {
		d.Code, d.Reason = http.StatusForbidden, pushOff(d.Host)
	}
	return d
}

// isLFSObject reports whether a kind of path is one LFS object.
func isLFSObject(kind string) bool {
	return kind != lfsBatchKind && (strings.HasPrefix(kind, "info/lfs/objects/") || strings.HasPrefix(kind, "gitlab-lfs/objects/"))
}

func pushOff(host string) string {
	return "vault: pushing to " + host + " is turned off in this vault"
}

// methodAllowed reports whether git or git-lfs uses method for this kind
// of path. Any other method is refused before a token is read, so a
// method that makes a server repeat the request (TRACE) never carries one.
func methodAllowed(kind, method string) bool {
	switch {
	case kind == "info/refs":
		return method == http.MethodGet
	case kind == "git-upload-pack", kind == "git-receive-pack", kind == lfsBatchKind, kind == "info/lfs/verify":
		return method == http.MethodPost
	case kind == "info/lfs/locks":
		// List locks, take a lock.
		return method == http.MethodGet || method == http.MethodPost
	case strings.HasPrefix(kind, "info/lfs/locks/"):
		// locks/verify and locks/<id>/unlock.
		return method == http.MethodPost
	case strings.HasPrefix(kind, "info/lfs/objects/"), strings.HasPrefix(kind, "gitlab-lfs/objects/"):
		// Download and upload of one object.
		return method == http.MethodGet || method == http.MethodPut
	}
	return false
}

func text(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}
