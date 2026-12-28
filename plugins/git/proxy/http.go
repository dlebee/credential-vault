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
	Host  string
	Entry Host
	Sub   string
	// RawSub is Sub as the caller wrote it, for an address that is sent
	// to the git host exactly as the git host named it.
	RawSub string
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
	// A ticket is on a link the proxy made. ticket: the request came
	// without the local token, which only a download may.
	query, signed := ticketQuery(r, local, now)
	ticket := false
	if signed.kind != noTicket {
		r = r.Clone(r.Context())
		r.URL.RawQuery = query
		ticket = len(r.Header.Values("X-CV-Token")) == 0
	}
	if ticket && r.Method != http.MethodGet || !ticket && !localTokenOK(r.Header.Get("X-CV-Token"), local) {
		text(w, http.StatusForbidden, "credential-vault: missing or wrong access token")
		return
	}
	hosts := effectiveHosts(r.Context(), cfg)
	var d decision
	if signed.kind == linkTicket {
		// An address the git host named in a batch answer: the ticket
		// says it may be asked, with this method, and nothing else does.
		d = decideLink(r.Method, r.URL.EscapedPath(), hosts)
	} else {
		d = decide(r.Method, r.URL.Path, r.URL.Query().Get("service"), hosts)
	}
	if d.Code != 0 {
		text(w, d.Code, d.Reason)
		return
	}
	if ticket && signed.kind != linkTicket && !isLFSObject(d.Kind) {
		text(w, http.StatusForbidden, "credential-vault: missing or wrong access token")
		return
	}
	// Only its body says whether a batch asks for downloads or uploads.
	// The git host gets that body and no query, so it cannot read another
	// operation from the address.
	pushOffBatch := d.Kind == lfsBatchKind && d.Entry.Push != pushAllow
	if pushOffBatch {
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
		batch = &lfsBatch{sent: added, channel: came, push: d.Entry.Push == pushAllow}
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
			pr.Out.URL.RawPath = d.RawSub
			if pushOffBatch {
				pr.Out.URL.RawQuery, pr.Out.URL.ForceQuery = "", false
			}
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
			// An answer without a body has nothing to search, whatever
			// encoding it names.
			if noBody(resp) {
				resp.Header.Del("Content-Encoding")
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
			if came.redirect(resp, r.Method, d, hosts, ticket, signed) {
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

// noBody reports whether an answer has no body.
func noBody(resp *http.Response) bool {
	return resp.ContentLength == 0 || resp.Body == nil || resp.Body == http.NoBody ||
		resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified ||
		(resp.Request != nil && resp.Request.Method == http.MethodHead)
}

// decideHost finds the git host a path is for, and its row.
func decideHost(path string) (d decision, key string) {
	rest, _ := strings.CutPrefix(path, "/")
	key, sub, _ := strings.Cut(rest, "/")
	return decision{Host: strings.ToLower(key), Sub: "/" + sub}, key
}

// served fills in the row of d's host, or the refusal when the vault
// does not serve that host.
func (d *decision) served(key string, hosts []Host) bool {
	if !pathHostRE.MatchString(d.Host) {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+key+" is not a git host in this vault"
		return false
	}
	h, ok := lookupHost(hosts, d.Host)
	if !ok {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+d.Host+" is not a git host in this vault"
		return false
	}
	if h.Off {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+d.Host+" is turned off on Git's Hosts tab"
		return false
	}
	d.Entry = h
	return true
}

// lfsLinkKind is the kind of an address that is no git or LFS path of
// its own, which the git host named in a batch answer.
const lfsLinkKind = "lfs link"

// decideLink is decide for a request whose ticket says the git host named
// this very address, with this method, in a batch answer. path is the
// path as the caller wrote it. The address goes to the git host as it
// was named. An upload still needs the host's push switch.
func decideLink(method, path string, hosts []Host) decision {
	d, key := decideHost(path)
	if !d.served(key, hosts) {
		return d
	}
	sub, err := url.PathUnescape(d.Sub)
	u := &url.URL{Path: sub, RawPath: d.Sub}
	if err != nil || unsafePath(u) || gitPathRE.MatchString(sub) {
		d.Code, d.Reason = http.StatusForbidden, "vault: only git smart-HTTP and LFS requests go through the vault"
		return d
	}
	d.Sub, d.RawSub, d.Kind = sub, d.Sub, lfsLinkKind
	d.Push = method == http.MethodPut
	if d.Push && d.Entry.Push != pushAllow {
		d.Code, d.Reason = http.StatusForbidden, pushOff(d.Host)
	}
	return d
}

func decide(method, path, service string, hosts []Host) decision {
	d, key := decideHost(path)
	if !d.served(key, hosts) {
		return d
	}
	h := d.Entry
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
