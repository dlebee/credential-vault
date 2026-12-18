// Package gitproxy is the vault's git smart-HTTP proxy (lab e13). It runs
// inside the vault on vsock 1029. git on the Mac sends plain HTTP/1.1
// requests, through the engine's local listener, as
//
//	/<host>/<repo path>/info/refs?service=git-upload-pack   (and so on)
//
// The proxy forwards them over TLS to https://<host> (full verification),
// adding the vault's token as Basic auth, but only when <host> matches the
// patterns of one of the vault's git host entries (a preset such as GitHub,
// or a custom pattern), and only that entry's token. Only git smart-HTTP and Git LFS
// paths go through, so the token can't reach the REST API. Each host has a
// push switch. An upstream 401 becomes a 403 with a text message, so git
// never asks a credential helper (or the Keychain) for the local URL.
package gitproxy

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/src/core/runner"
)

// Host is one git host entry the vault serves (one per preset, or one per
// custom pattern), keyed by its name in the hosts map.
type Host struct {
	URL   string `json:"url,omitempty"` // default https://<host>; tests point it elsewhere
	Push  bool   `json:"push"`          // allow git-receive-pack and LFS uploads
	Token string `json:"token"`         // where the token comes from: "gh" or "vault"
	// Patterns are the hosts this entry's token may go to: exact names,
	// "*.example.com" (one label) or "**.example.com" (any depth), as in
	// runner.Match. Empty: only the entry's own name.
	Patterns []string `json:"patterns,omitempty"`
	// Bearer sends the token as "Authorization: Bearer" (Entra tokens for
	// Azure DevOps) instead of Basic.
	Bearer bool `json:"bearer,omitempty"`
	// User is the Basic user sent with the token (default x-access-token;
	// Bitbucket access tokens need x-token-auth).
	User string `json:"user,omitempty"`
	// TokenKey names the "vault" token file (/root/.cv/git/tokens/<key>).
	TokenKey string `json:"tokenKey,omitempty"`
	// Upstreams: tests only, where a concrete host really is.
	Upstreams map[string]string `json:"upstreams,omitempty"`
}

var pathHostRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*(:[0-9]{1,5})?$`)

// Covers reports whether host (from the request path) is one of this
// entry's hosts.
func (h Host) Covers(key, host string) bool {
	pats := h.Patterns
	if len(pats) == 0 {
		pats = []string{key}
	}
	withPort := func(s string) string {
		if strings.Contains(s, ":") {
			return s
		}
		return s + ":443"
	}
	for _, p := range pats {
		if runner.Match(withPort(p), withPort(host)) {
			return true
		}
	}
	return false
}

// Lookup finds the entry whose patterns cover host: an entry named host
// first, then the others in name order.
func Lookup(hosts map[string]Host, host string) (string, Host, bool) {
	if !pathHostRE.MatchString(host) {
		return "", Host{}, false
	}
	if h, ok := hosts[host]; ok && h.Covers(host, host) {
		return host, h, true
	}
	keys := make([]string, 0, len(hosts))
	for k := range hosts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if hosts[k].Covers(k, host) {
			return k, hosts[k], true
		}
	}
	return "", Host{}, false
}

// Proxy serves git requests for the hosts Hosts returns.
type Proxy struct {
	Hosts     func() (map[string]Host, error)
	Token     func(host string, h Host) (string, error) // the token, read inside the vault at request time
	Transport http.RoundTripper                         // shared: one per request leaks connections (e13 G7)
	Audit     func(format string, a ...any)
	seq       atomic.Int64
}

var gitPathRE = regexp.MustCompile(`^/[A-Za-z0-9._~-]+(?:/[A-Za-z0-9._~-]+)*/(info/refs|git-upload-pack|git-receive-pack|info/lfs/objects/batch|info/lfs/objects/[0-9a-f]{64}|info/lfs/locks(?:/[A-Za-z0-9/_-]*)?)$`)

// Decision is what the proxy does with one request, before it forwards.
type Decision struct {
	Host   string // the requested host
	Entry  string // the entry that covers it
	Sub    string // path after the host
	Kind   string // info/refs, git-upload-pack, git-receive-pack, info/lfs/...
	Push   bool
	Code   int    // 0: forward; otherwise the refusal's status
	Reason string // refusal message, one line
}

// Decide applies the routing and deny rules.
func Decide(method, path, service string, hosts map[string]Host) Decision {
	rest, _ := strings.CutPrefix(path, "/")
	key, sub, _ := strings.Cut(rest, "/")
	d := Decision{Host: key, Sub: "/" + sub}
	entry, h, ok := Lookup(hosts, key)
	d.Entry = entry
	if !ok {
		d.Code, d.Reason = http.StatusForbidden, "vault: "+key+" is not a git host in this vault"
		return d
	}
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
	case (d.Kind == "info/refs" && method != "GET") || ((d.Kind == "git-upload-pack" || d.Kind == "git-receive-pack") && method != "POST"):
		d.Code, d.Reason = http.StatusMethodNotAllowed, "vault: method not allowed"
		return d
	}
	d.Push = service == "git-receive-pack" || d.Kind == "git-receive-pack" ||
		(strings.HasPrefix(d.Kind, "info/lfs/objects/") && d.Kind != "info/lfs/objects/batch" && method == "PUT")
	if d.Push && !h.Push {
		d.Code, d.Reason = http.StatusForbidden, "vault: pushing to "+key+" is turned off in this vault"
	}
	return d
}

// Text answers with a one-line text/plain body: git prints it as "remote: …"
// only for text/plain (e13 G8).
func Text(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	fmt.Fprintln(w, msg)
}

func (p *Proxy) audit(f string, a ...any) {
	if p.Audit != nil {
		p.Audit(f, a...)
	}
}

func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := p.seq.Add(1)
	t0 := time.Now()
	hosts, err := p.Hosts()
	if err != nil {
		p.audit("git-http #%d DENY %s %s: %v", id, r.Method, r.URL.Path, err)
		Text(w, http.StatusServiceUnavailable, "vault: "+err.Error())
		return
	}
	svc := r.URL.Query().Get("service")
	d := Decide(r.Method, r.URL.Path, svc, hosts)
	if d.Code != 0 {
		p.audit("git-http #%d DENY %s %s%s: %s", id, r.Method, d.Host, d.Sub, strings.TrimPrefix(d.Reason, "vault: "))
		Text(w, d.Code, d.Reason)
		return
	}
	h := hosts[d.Entry]
	token, err := p.Token(d.Host, h)
	if err != nil || token == "" {
		msg := "no token for " + d.Host + ": sign in inside the vault"
		if err != nil {
			msg = err.Error()
		}
		p.audit("git-http #%d DENY %s: %s", id, d.Host, msg)
		Text(w, http.StatusServiceUnavailable, "vault: "+msg)
		return
	}
	base := "https://" + d.Host
	if u, ok := h.Upstreams[d.Host]; ok {
		base = u
	} else if h.URL != "" && d.Host == d.Entry {
		base = h.URL
	}
	user := h.User
	if user == "" {
		user = "x-access-token"
	}
	target, err := url.Parse(base)
	if err != nil || target.Scheme != "https" {
		Text(w, http.StatusServiceUnavailable, "vault: bad URL for "+d.Host)
		return
	}
	var sent atomic.Int64
	if r.Body != nil {
		r.Body = countingBody{r.Body, &sent}
	}
	inHost := r.Host
	kind := d.Kind
	rp := &httputil.ReverseProxy{
		Transport:     p.Transport,
		FlushInterval: -1,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.URL.Path = strings.TrimSuffix(target.Path, "/") + d.Sub
			pr.Out.URL.RawPath = ""
			pr.Out.Host = target.Host
			for _, k := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Cv-Token", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Forwarded"} {
				pr.Out.Header.Del(k)
			}
			if h.Bearer {
				pr.Out.Header.Set("Authorization", "Bearer "+token)
			} else {
				pr.Out.Header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(user+":"+token)))
			}
			if kind == "info/lfs/objects/batch" {
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			if resp.StatusCode == http.StatusUnauthorized {
				// Never let git see a 401 (e13 G2).
				resp.Header.Del("WWW-Authenticate")
				resp.Header.Del("Lfs-Authenticate")
				resp.StatusCode, resp.Status = http.StatusForbidden, "403 Forbidden"
				msg := "vault: " + d.Host + " rejected the vault's token (expired or revoked?): sign in again inside the vault\n"
				resp.Body.Close()
				resp.Body = io.NopCloser(strings.NewReader(msg))
				resp.ContentLength = int64(len(msg))
				resp.Header.Set("Content-Length", strconv.Itoa(len(msg)))
				resp.Header.Set("Content-Type", "text/plain; charset=utf-8")
				return nil
			}
			if kind == "info/lfs/objects/batch" && resp.StatusCode == 200 {
				return rewriteLFSBatch(resp, base, "http://"+inHost+"/"+d.Host)
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			Text(w, http.StatusBadGateway, "vault: cannot reach "+d.Host+": "+err.Error())
		},
	}
	cw := &countingWriter{ResponseWriter: w, code: 200}
	rp.ServeHTTP(cw, r)
	what := kind
	if svc != "" {
		what += "?service=" + svc
	}
	p.audit("git-http #%d %s %s %s%s -> %d sent=%d recv=%d %v", id, r.Method, what, d.Host,
		strings.TrimSuffix(d.Sub, "/"+kind), cw.code, sent.Load(), cw.n, time.Since(t0).Round(time.Millisecond))
}

type countingBody struct {
	io.ReadCloser
	n *atomic.Int64
}

func (c countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.n.Add(int64(n))
	return n, err
}

type countingWriter struct {
	http.ResponseWriter
	n    int64
	code int
}

func (c *countingWriter) WriteHeader(code int) { c.code = code; c.ResponseWriter.WriteHeader(code) }
func (c *countingWriter) Write(p []byte) (int, error) {
	n, err := c.ResponseWriter.Write(p)
	c.n += int64(n)
	return n, err
}
func (c *countingWriter) Flush() {
	if f, ok := c.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

// rewriteLFSBatch points same-host action hrefs back at the Mac listener and
// drops their per-action Authorization (the proxy adds the token itself).
// Hrefs on other hosts (presigned storage URLs) are left alone.
func rewriteLFSBatch(resp *http.Response, upstreamURL, localPrefix string) error {
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	resp.Body.Close()
	if err != nil {
		return err
	}
	var doc map[string]any
	if json.Unmarshal(b, &doc) == nil {
		objs, _ := doc["objects"].([]any)
		for _, o := range objs {
			om, _ := o.(map[string]any)
			acts, _ := om["actions"].(map[string]any)
			for _, a := range acts {
				am, _ := a.(map[string]any)
				href, _ := am["href"].(string)
				if rest, ok := strings.CutPrefix(href, strings.TrimSuffix(upstreamURL, "/")); ok {
					am["href"] = localPrefix + rest
					if h, ok := am["header"].(map[string]any); ok {
						delete(h, "Authorization")
					}
				}
			}
		}
		if nb, err := json.Marshal(doc); err == nil {
			b = nb
		}
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	resp.ContentLength = int64(len(b))
	resp.Header.Set("Content-Length", strconv.Itoa(len(b)))
	return nil
}
