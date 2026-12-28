package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type cachedExec struct {
	token string
	exp   time.Time
}

type proxy struct {
	store *store
	// signIns reaches the plugins that sign in for clusters whose
	// kubeconfig has an exec entry. kubed runs no such command itself.
	signIns *signIns
	now     func() time.Time
	tokens  sync.Map // execKey -> cachedExec

	// trMu guards trs: one upstream transport per cluster, kept across
	// requests so connections are reused. Each upstream connection leaves
	// the vault through the egress proxy over vsock, and the VM holds only
	// a few hundred of those at once.
	trMu sync.Mutex
	trs  map[string]clusterTransport

	// flightMu guards flights: at most one sign-in per cluster at a
	// time; requests that arrive meanwhile wait for it. It is also held
	// to put a token in the cache and to forget a cluster.
	flightMu sync.Mutex
	flights  map[string]*tokenFlight
	// execSlots caps sign-ins across all clusters. A provider plugin runs
	// its own tools for each one, and those can be large (a Python
	// process of about 100 MB): 22 clusters at once ran a 2 GB vault out
	// of memory, and the kernel killed kubed (20 Dec 2026).
	execOnce  sync.Once
	execSlots chan struct{}
}

// maxExecRuns is how many sign-ins are asked of provider plugins at once;
// the rest wait their turn.
const maxExecRuns = 4

type tokenFlight struct {
	done  chan struct{}
	token string
	err   error
}

type clusterTransport struct {
	key string // the TLS settings it was made with
	tr  *http.Transport
}

const execRefreshSkew = 30 * time.Second

// apiMethods are the methods the Kubernetes API uses. Any other (TRACE,
// CONNECT, a made-up one) is refused before a credential is read: a
// server may answer such a request by sending it back, token included.
var apiMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true, http.MethodPut: true,
	http.MethodPatch: true, http.MethodDelete: true, http.MethodOptions: true,
}

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !apiMethods[r.Method] {
		w.Header().Set("Allow", "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS")
		http.Error(w, "this method is not used by the Kubernetes API", http.StatusMethodNotAllowed)
		return
	}
	name, rest := splitClusterPath(r.URL.Path)
	byPath := name != ""
	if !byPath {
		name = strings.TrimSpace(r.Header.Get("X-Cv-Cluster"))
		rest = r.URL.Path
	}
	if name == "" {
		http.Error(w, "cluster name missing: put it in the path or X-Cv-Cluster", http.StatusBadRequest)
		return
	}
	// "." and ".." are steps in a path, not names: no cluster is served
	// under one, also one stored before such names were refused.
	if onlyDots(name) {
		http.Error(w, "a cluster name cannot be only dots: remove this cluster and add it again under another name", http.StatusNotFound)
		return
	}
	meta, creds, err := p.store.get(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	// A cluster whose certificate is not checked gets no credential, and
	// no request at all, before the person has approved that.
	if meta.CertUnconfirmed {
		http.Error(w, errCertUnconfirmed.Error(), http.StatusBadGateway)
		return
	}
	p.store.touch(name)
	target, err := url.Parse(creds.Server)
	if err != nil {
		http.Error(w, "cluster server is invalid", http.StatusBadGateway)
		return
	}
	// Whom kubed will trust as this cluster is settled before its sign-in
	// is used: with a certificate authority that cannot be read, no token
	// is fetched and nothing is sent.
	upgrade := isUpgrade(r)
	var rt http.RoundTripper
	var tlsCfg *tls.Config
	if upgrade {
		tlsCfg, err = tlsConfig(creds)
	} else {
		rt, err = p.transport(name, creds)
	}
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	auth, err := p.authorize(r.Context(), name, meta.SignIn, creds)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	ans := answerCheck{p: p, cluster: name, tokenKey: execKey(name, creds), target: target, token: auth, from: requestPath(r, name, byPath)}

	if upgrade {
		p.serveUpgrade(w, r, target, rest, creds, auth, tlsCfg, ans)
		return
	}

	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Director: func(req *http.Request) {
			req.URL.Scheme = target.Scheme
			req.URL.Host = target.Host
			req.URL.Path = joinURLPath(target.Path, rest)
			req.URL.RawQuery = r.URL.RawQuery
			req.Host = target.Host
			stripClientCreds(req.Header)
			applyClusterCreds(req, creds, auth)
		},
		Transport:      rt,
		ModifyResponse: ans.check,
		ErrorHandler:   proxyError,
	}
	rp.ServeHTTP(w, r)
}

// answerCheck looks at what a cluster answered before any of it goes back
// to the caller.
type answerCheck struct {
	p        *proxy
	cluster  string
	tokenKey string
	target   *url.URL   // the cluster's stored address
	from     callerPath // the caller's path inside the cluster
	token    string     // the bearer token kubed added, if any
}

// maxCheckedBody is the largest answer body read whole to look for the
// token. Longer answers and answers of unknown length (watches, logs) are
// passed on as they come.
const maxCheckedBody = 64 << 10

// minCheckedToken keeps a very short token from matching ordinary text.
const minCheckedToken = 16

var (
	errRedirectElsewhere = errors.New("the cluster's answer was refused: it redirects to an address outside this cluster")
	errTokenInAnswer     = errors.New("the cluster's answer was refused: it contains the sign-in token the vault keeps for this cluster")
)

// check refuses an answer that would move the caller to another cluster's
// credentials or hand back this cluster's token. A redirect inside the
// cluster is rewritten so that the caller follows it inside the cluster.
func (a answerCheck) check(resp *http.Response) error {
	if resp == nil {
		return nil
	}
	if resp.StatusCode == http.StatusUnauthorized {
		a.p.tokens.Delete(a.tokenKey)
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		if _, has := resp.Header["Location"]; has {
			loc, err := channelLocation(a.cluster, a.target, resp.Request.URL, a.from, resp.Header.Get("Location"))
			if err != nil {
				return err
			}
			resp.Header.Set("Location", loc)
		}
	}
	if len(a.token) < minCheckedToken {
		return nil
	}
	for _, vals := range resp.Header {
		for _, v := range vals {
			if strings.Contains(v, a.token) {
				return errTokenInAnswer
			}
		}
	}
	if resp.Body == nil || resp.ContentLength <= 0 || resp.ContentLength > maxCheckedBody || !plainTextAnswer(resp) {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxCheckedBody+1))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	if bytes.Contains(body, []byte(a.token)) {
		return errTokenInAnswer
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	return nil
}

// plainTextAnswer reports whether resp is uncompressed JSON, YAML or text.
func plainTextAnswer(resp *http.Response) bool {
	if enc := strings.TrimSpace(resp.Header.Get("Content-Encoding")); enc != "" && !strings.EqualFold(enc, "identity") {
		return false
	}
	mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil {
		return false
	}
	return strings.HasPrefix(mt, "text/") || strings.HasSuffix(mt, "json") || strings.HasSuffix(mt, "yaml")
}

// channelLocation turns the Location of a redirect the cluster sent in
// answer to sent into one the caller can follow on the channel. Every
// cluster of the vault is a path on the same channel address, and kubed
// adds a cluster's credentials to whatever arrives under its path, so the
// only redirect passed back is one that stays in the same cluster: same
// scheme, host and port as the cluster's stored address, under its base
// path. Anything else is refused.
//
// It is returned relative to the caller's own request ("proxy/?page=2",
// "../login"), never as a host or a path from the root. A caller that
// talks to the channel and one that goes through kubectl proxy, which
// puts the cluster's path in front itself, both resolve it against the
// address they asked and land in the same cluster. from is the caller's
// request path inside the cluster, as it was written. kubed counts the
// ".." steps itself and never writes more than from has folders, so the
// result cannot lead above the cluster's path.
func channelLocation(cluster string, target, sent *url.URL, from callerPath, location string) (string, error) {
	ref, err := url.Parse(location)
	if err != nil {
		return "", errRedirectElsewhere
	}
	to := sent.ResolveReference(ref)
	if to.Opaque != "" || to.User != nil || to.Scheme != target.Scheme || hostAndPort(to) != hostAndPort(target) {
		return "", errRedirectElsewhere
	}
	// No "." or ".." may be left for the caller to resolve: it would
	// lead out of the cluster's path.
	if strings.Contains(to.Path, `\`) {
		return "", errRedirectElsewhere
	}
	for _, seg := range strings.Split(to.Path, "/") {
		if seg == "." || seg == ".." {
			return "", errRedirectElsewhere
		}
	}
	path := to.EscapedPath()
	if base := strings.TrimSuffix(target.EscapedPath(), "/"); base != "" {
		if path != base && !strings.HasPrefix(path, base+"/") {
			return "", errRedirectElsewhere
		}
		path = path[len(base):]
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	if !from.ok {
		return "", errRedirectFrom
	}
	var out string
	if from.path == "" {
		// The request was the cluster's name alone ("/lab"), or "/" with
		// the name in a header: the answer starts with the name.
		out = cluster + path
	} else {
		out = relativePath(from.path, path)
	}
	if to.RawQuery != "" || to.ForceQuery {
		out += "?" + to.RawQuery
	}
	if to.Fragment != "" {
		out += "#" + to.EscapedFragment()
	}
	return out, nil
}

// errRedirectFrom refuses a redirect when the caller's own path has "."
// or ".." steps: where a relative answer leads from there depends on how
// the caller reads them.
var errRedirectFrom = errors.New("the cluster's answer was refused: its redirect cannot be followed from a request path with . or .. in it")

// callerPath is the path the caller asked inside a cluster, still
// escaped as it was written: "/api/v1/pods", or "" when the request was
// the cluster's name alone. ok is false when a relative address cannot be
// safely resolved from it.
type callerPath struct {
	path string
	ok   bool
}

// requestPath returns the caller's path inside cluster name. byPath says
// the name was the first part of the path, not the X-Cv-Cluster header.
func requestPath(r *http.Request, name string, byPath bool) callerPath {
	p := r.URL.EscapedPath()
	if byPath {
		// The name must be written plainly, so that what follows it is
		// what the caller resolves a relative address against.
		var found bool
		if p, found = strings.CutPrefix(p, "/"+name); !found || (p != "" && !strings.HasPrefix(p, "/")) {
			return callerPath{}
		}
	} else {
		// With the name in a header the path can only be "/": any first
		// part of a path is read as a cluster's name. The answer then
		// starts with the name, as for a request of the name alone.
		if p != "/" {
			return callerPath{}
		}
		p = ""
	}
	if strings.Contains(p, `\`) {
		return callerPath{}
	}
	for _, seg := range strings.Split(p, "/") {
		plain, err := url.PathUnescape(seg)
		if err != nil || plain == "." || plain == ".." || strings.Contains(plain, `\`) {
			return callerPath{}
		}
	}
	return callerPath{path: p, ok: true}
}

// relativePath writes the path to as a reference relative to the path
// from. Both start with "/" and have no "." or ".." parts. It goes up
// only as far as the two differ, so never above from's first folder.
func relativePath(from, to string) string {
	dirs := strings.Split(from[1:], "/")
	dirs = dirs[:len(dirs)-1]
	parts := strings.Split(to[1:], "/")
	same := 0
	for same < len(dirs) && same < len(parts)-1 && dirs[same] == parts[same] {
		same++
	}
	rel := strings.Repeat("../", len(dirs)-same) + strings.Join(parts[same:], "/")
	first, _, _ := strings.Cut(rel, "/")
	// "./" keeps the result a path: an empty first part would read as a
	// host ("//name") or a path from the root, one with a colon as a
	// scheme, and an empty result as the request itself.
	if rel == "" || first == "" || strings.Contains(first, ":") {
		rel = "./" + rel
	}
	return rel
}

// hostAndPort is u's host in lower case with its port, the scheme's own
// when none is written.
func hostAndPort(u *url.URL) string {
	port := u.Port()
	if port == "" {
		port = "80"
		if u.Scheme == "https" {
			port = "443"
		}
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

func proxyError(w http.ResponseWriter, r *http.Request, err error) {
	msg := "cluster request failed"
	if err != nil {
		msg = err.Error()
	}
	if !errors.Is(err, context.Canceled) {
		log.Printf("proxy %s %s: %s", r.Method, r.URL.Path, msg)
	}
	http.Error(w, msg, http.StatusBadGateway)
}

// serveUpgrade sends an upgrade request (exec, attach, port-forward) on a
// connection of its own. The two sides are joined only once the cluster
// has answered 101. Any other answer is checked and returned like a normal
// one, and the connection is closed: nothing the caller writes after its
// request reaches the cluster without going through ServeHTTP again.
func (p *proxy) serveUpgrade(w http.ResponseWriter, r *http.Request, target *url.URL, rest string, creds kubeFile, auth string, tlsCfg *tls.Config, ans answerCheck) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade not supported", http.StatusInternalServerError)
		return
	}
	up, err := p.dialUpstream(target, tlsCfg)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	// A caller that goes away while the cluster has not answered yet.
	stop := context.AfterFunc(r.Context(), func() { _ = up.Close() })
	defer stop()

	out := r.Clone(r.Context())
	out.URL.Scheme = target.Scheme
	out.URL.Host = target.Host
	out.URL.Path = joinURLPath(target.Path, rest)
	out.RequestURI = ""
	out.Host = target.Host
	stripClientCreds(out.Header)
	applyClusterCreds(out, creds, auth)
	if err := out.Write(up); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	br := bufio.NewReader(up)
	var resp *http.Response
	for {
		if resp, err = http.ReadResponse(br, out); err != nil {
			proxyError(w, r, err)
			return
		}
		// 100 Continue and the like come before the real answer.
		if resp.StatusCode >= 200 || resp.StatusCode == http.StatusSwitchingProtocols {
			break
		}
	}
	defer resp.Body.Close()
	if err := ans.check(resp); err != nil {
		proxyError(w, r, err)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		h := w.Header()
		for k, vals := range resp.Header {
			if !hopHeaders[k] {
				h[k] = vals
			}
		}
		h.Set("Connection", "close")
		w.WriteHeader(resp.StatusCode)
		rc := http.NewResponseController(w)
		buf := make([]byte, 32<<10)
		for {
			n, err := resp.Body.Read(buf)
			if n > 0 {
				if _, werr := w.Write(buf[:n]); werr != nil {
					return
				}
				_ = rc.Flush()
			}
			if err != nil {
				return
			}
		}
	}
	client, brw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	resp.Body = nil
	if err := resp.Write(client); err != nil {
		return
	}
	go func() { _, _ = io.Copy(up, brw) }()
	_, _ = io.Copy(client, br)
}

// hopHeaders belong to one connection and are not copied to the caller.
var hopHeaders = map[string]bool{
	"Connection": true, "Keep-Alive": true, "Proxy-Authenticate": true, "Proxy-Connection": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
}

func (p *proxy) dialUpstream(target *url.URL, tlsCfg *tls.Config) (net.Conn, error) {
	host := target.Host
	if !strings.Contains(host, ":") {
		if target.Scheme == "https" {
			host += ":443"
		} else {
			host += ":80"
		}
	}
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	proxyURL := httpsProxy()
	var raw net.Conn
	var err error
	if proxyURL != nil && target.Scheme == "https" {
		raw, err = dialCONNECT(dialer, proxyURL, host)
	} else {
		raw, err = dialer.Dial("tcp", host)
	}
	if err != nil {
		return nil, err
	}
	if target.Scheme != "https" {
		return raw, nil
	}
	cfg := tlsCfg.Clone()
	cfg.ServerName = target.Hostname()
	tlsConn := tls.Client(raw, cfg)
	if err := tlsConn.Handshake(); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return tlsConn, nil
}

func dialCONNECT(d *net.Dialer, proxyURL *url.URL, host string) (net.Conn, error) {
	conn, err := d.Dial("tcp", proxyURL.Host)
	if err != nil {
		return nil, err
	}
	req := "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		_ = conn.Close()
		return nil, err
	}
	buf := make([]byte, 0, 256)
	tmp := make([]byte, 128)
	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if i := strings.Index(string(buf), "\r\n\r\n"); i >= 0 {
				head := string(buf[:i])
				if !strings.Contains(head, " 200 ") {
					_ = conn.Close()
					return nil, fmt.Errorf("proxy CONNECT failed")
				}
				extra := buf[i+4:]
				if len(extra) > 0 {
					return &prefixConn{Conn: conn, prefix: extra}, nil
				}
				return conn, nil
			}
		}
		if err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
}

type prefixConn struct {
	net.Conn
	prefix []byte
}

func (c *prefixConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// transport is the cluster's upstream transport, made once and reused
// while its TLS settings stay the same. It uses HTTP/2 to the API
// server, so every request and watch for one cluster shares a connection.
// Upgrades (exec, port-forward) do not use it: serveUpgrade dials its own
// HTTP/1.1 connection.
func (p *proxy) transport(cluster string, creds kubeFile) (http.RoundTripper, error) {
	key := transportKey(creds)
	p.trMu.Lock()
	defer p.trMu.Unlock()
	if ct, ok := p.trs[cluster]; ok {
		if ct.key == key {
			return ct.tr, nil
		}
		ct.tr.CloseIdleConnections()
		delete(p.trs, cluster)
	}
	tr, err := newUpstreamTransport(creds)
	if err != nil {
		return nil, err
	}
	if p.trs == nil {
		p.trs = map[string]clusterTransport{}
	}
	p.trs[cluster] = clusterTransport{key: key, tr: tr}
	return tr, nil
}

func transportKey(creds kubeFile) string {
	h := sha256.New()
	for _, b := range [][]byte{creds.CAData, creds.CertData, creds.KeyData} {
		h.Write(b)
		h.Write([]byte{0})
	}
	fmt.Fprintf(h, "%t", creds.Insecure)
	return hex.EncodeToString(h.Sum(nil))
}

func newUpstreamTransport(creds kubeFile) (*http.Transport, error) {
	cfg, err := tlsConfig(creds)
	if err != nil {
		return nil, err
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = cfg
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = 0
	tr.DisableCompression = true
	return tr, nil
}

// errCAAtUse is what a stored cluster answers when the certificate
// authority in its kubeconfig cannot be read.
var errCAAtUse = errors.New("this cluster's certificate authority cannot be read: remove it and add it again")

// clusterRoots is the pool a cluster's server certificate must chain to
// when its kubeconfig gives a certificate authority: that authority and no
// other. Nil with no error means the kubeconfig gives none.
func clusterRoots(creds kubeFile) (*x509.CertPool, error) {
	if len(creds.CAData) == 0 {
		return nil, nil
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(creds.CAData) {
		return nil, errCAAtUse
	}
	return pool, nil
}

// tlsConfig is how kubed checks the cluster's server. A kubeconfig that
// names the cluster's certificate authority is taken at its word, as
// kubectl does: only that authority is trusted for the cluster, not the
// system's roots beside it. The system's roots are for a kubeconfig that
// names none.
func tlsConfig(creds kubeFile) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if creds.Insecure {
		cfg.InsecureSkipVerify = true
	}
	pool, err := clusterRoots(creds)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		pool, err = x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if path := os.Getenv("SSL_CERT_FILE"); path != "" {
			if pem, err := os.ReadFile(path); err == nil {
				pool.AppendCertsFromPEM(pem)
			}
		}
	}
	cfg.RootCAs = pool
	if len(creds.CertData) > 0 && len(creds.KeyData) > 0 {
		if cert, err := tls.X509KeyPair(creds.CertData, creds.KeyData); err == nil {
			cfg.Certificates = []tls.Certificate{cert}
		}
	}
	return cfg, nil
}

func (p *proxy) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

// authorize returns the bearer token to add for cluster, if any. A
// cluster that signs in with a command gets its token from the provider
// plugin that claimed it (signedBy, empty when none has yet).
func (p *proxy) authorize(ctx context.Context, cluster, signedBy string, creds kubeFile) (string, error) {
	if creds.Token != "" {
		return creds.Token, nil
	}
	if creds.Exec == nil {
		return "", nil
	}
	// A cached token belongs to the cluster it was fetched for: this
	// name, this address and this sign-in. Another cluster that later
	// takes the name does not get it.
	key := execKey(cluster, creds)
	if v, ok := p.tokens.Load(key); ok {
		if cached, _ := v.(cachedExec); cached.token != "" && p.tokenFresh(cached) {
			return cached.token, nil
		}
	}
	// One sign-in per cluster: a client that opens many connections at
	// once (a cluster watcher's first lists) would otherwise have the
	// provider plugin run its tools once per request.
	p.flightMu.Lock()
	if f, ok := p.flights[key]; ok {
		p.flightMu.Unlock()
		select {
		case <-f.done:
			return f.token, f.err
		case <-ctx.Done():
			return "", ctx.Err()
		}
	}
	if p.flights == nil {
		p.flights = map[string]*tokenFlight{}
	}
	f := &tokenFlight{done: make(chan struct{})}
	p.flights[key] = f
	p.flightMu.Unlock()
	// The fetch does not belong to the request that started it: it waits
	// for a slot and runs to the end even if that request gives up, so
	// the next request for the cluster finds the token cached.
	go func() {
		p.execOnce.Do(func() { p.execSlots = make(chan struct{}, maxExecRuns) })
		p.execSlots <- struct{}{}
		f.token, f.err = p.fetchToken(context.Background(), cluster, signedBy, creds)
		<-p.execSlots
		p.flightMu.Lock()
		delete(p.flights, key)
		p.flightMu.Unlock()
		close(f.done)
	}()
	select {
	case <-f.done:
		return f.token, f.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// signInTimeout bounds one question to a provider plugin.
const signInTimeout = 2 * time.Minute

// fetchToken asks the provider plugin for the cluster's token and caches
// it. kubed runs nothing itself: the stored exec entry and the cluster's
// address go to the provider as data, and the token that comes back is
// kept only for this cluster at this address. With no provider recorded
// (a cluster stored by a version that ran the command itself), or with one
// that is not in the vault any more, every provider in the vault is asked,
// and the one that answers is recorded.
func (p *proxy) fetchToken(ctx context.Context, cluster, signedBy string, creds kubeFile) (token string, err error) {
	ctx, cancel := context.WithTimeout(ctx, signInTimeout)
	defer cancel()
	start := time.Now()
	got, err := p.signIns.ask(ctx, creds, false, signedBy)
	took := time.Since(start).Round(time.Millisecond)
	if err != nil {
		// Never the token: the cluster, how long, and the reason.
		log.Printf("token for %s: no sign-in after %s: %v", cluster, took, err)
		p.signIns.noteToken(cluster, err.Error())
		return "", err
	}
	log.Printf("token for %s: %s answered in %s", cluster, got.Plugin, took)
	p.signIns.noteToken(cluster, "")
	if p.store != nil {
		p.store.setSignIn(cluster, creds, got.Plugin, got.Answer.Exec)
	}
	cached := cachedExec{token: got.Answer.Token}
	if got.Answer.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, got.Answer.ExpiresAt); err == nil {
			cached.exp = exp
		} else if exp, err := time.Parse(time.RFC3339Nano, got.Answer.ExpiresAt); err == nil {
			cached.exp = exp
		}
	}
	p.cacheToken(cluster, creds, cached)
	return got.Answer.Token, nil
}

// execKey names the cache entry of a cluster's exec token: the cluster's
// name and a digest of what the token is for (the address it goes to, how
// that server is checked, the sign-in entry).
func execKey(cluster string, creds kubeFile) string {
	h := sha256.New()
	part := func(b []byte) {
		fmt.Fprintf(h, "%d:", len(b))
		h.Write(b)
	}
	part([]byte(creds.Server))
	part(creds.CAData)
	fmt.Fprintf(h, "%t", creds.Insecure)
	if creds.Exec != nil {
		part([]byte(creds.Exec.Command))
		for _, a := range creds.Exec.Args {
			part([]byte(a))
		}
	}
	return cluster + "\x00" + hex.EncodeToString(h.Sum(nil))
}

// cacheToken keeps a fetched token, unless the cluster was removed or
// replaced while the fetch ran.
func (p *proxy) cacheToken(cluster string, creds kubeFile, cached cachedExec) {
	key := execKey(cluster, creds)
	p.flightMu.Lock()
	defer p.flightMu.Unlock()
	if p.store != nil {
		if _, now, err := p.store.get(cluster); err != nil || execKey(cluster, now) != key {
			return
		}
	}
	p.tokens.Store(key, cached)
}

// forget drops what kubed holds in memory for removed clusters: cached
// exec tokens and the connections to their servers.
func (p *proxy) forget(names []string) {
	p.flightMu.Lock()
	p.tokens.Range(func(k, _ any) bool {
		for _, n := range names {
			if strings.HasPrefix(k.(string), n+"\x00") {
				p.tokens.Delete(k)
			}
		}
		return true
	})
	p.flightMu.Unlock()
	p.signIns.forget(names)
	p.trMu.Lock()
	for _, n := range names {
		if ct, ok := p.trs[n]; ok {
			ct.tr.CloseIdleConnections()
			delete(p.trs, n)
		}
	}
	p.trMu.Unlock()
}

func (p *proxy) tokenFresh(cached cachedExec) bool {
	if cached.exp.IsZero() {
		return true
	}
	return p.clock().Before(cached.exp.Add(-execRefreshSkew))
}

func stripClientCreds(h http.Header) {
	h.Del("Authorization")
	h.Del("Proxy-Authorization")
	for k := range h {
		if strings.HasPrefix(strings.ToLower(k), "impersonate-") {
			h.Del(k)
		}
	}
	h.Del("X-Cv-Cluster")
}

func applyClusterCreds(req *http.Request, creds kubeFile, token string) {
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
}

func isUpgrade(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade") {
		return true
	}
	return false
}

func splitClusterPath(path string) (cluster, rest string) {
	path = strings.TrimPrefix(path, "/")
	if path == "" {
		return "", "/"
	}
	cluster, rest, ok := strings.Cut(path, "/")
	if !ok {
		return cluster, "/"
	}
	return cluster, "/" + rest
}

func joinURLPath(base, rest string) string {
	if rest == "" {
		rest = "/"
	}
	if base == "" || base == "/" {
		return rest
	}
	return strings.TrimSuffix(base, "/") + rest
}

func httpsProxy() *url.URL {
	raw := os.Getenv("HTTPS_PROXY")
	if raw == "" {
		raw = os.Getenv("https_proxy")
	}
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	return u
}
