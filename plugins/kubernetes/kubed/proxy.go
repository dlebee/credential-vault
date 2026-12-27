package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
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
	store  *store
	run    Runner
	now    func() time.Time
	tokens sync.Map // cluster -> cachedExec

	// trMu guards trs: one upstream transport per cluster, kept across
	// requests so connections are reused. Each upstream connection leaves
	// the vault through the egress proxy over vsock, and the VM holds only
	// a few hundred of those at once.
	trMu sync.Mutex
	trs  map[string]clusterTransport

	// flightMu guards flights: at most one exec credential run per
	// cluster at a time; requests that arrive meanwhile wait for it.
	flightMu sync.Mutex
	flights  map[string]*tokenFlight
	// execSlots caps exec credential runs across all clusters. Each run
	// is kubelogin plus az (a Python process of about 100 MB): 22
	// clusters at once ran a 2 GB vault out of memory, and the kernel
	// killed kubed (20 Dec 2026).
	execOnce  sync.Once
	execSlots chan struct{}
}

// maxExecRuns is how many exec credential commands run at once; the rest
// wait their turn.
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

func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	name, rest := splitClusterPath(r.URL.Path)
	if name == "" {
		name = strings.TrimSpace(r.Header.Get("X-Cv-Cluster"))
		rest = r.URL.Path
	}
	if name == "" {
		http.Error(w, "cluster name missing: put it in the path or X-Cv-Cluster", http.StatusBadRequest)
		return
	}
	meta, creds, err := p.store.get(name)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	p.store.touch(name)
	target, err := url.Parse(creds.Server)
	if err != nil {
		http.Error(w, "cluster server is invalid", http.StatusBadGateway)
		return
	}
	auth, err := p.authorize(r.Context(), name, creds)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}

	if isUpgrade(r) {
		p.serveUpgrade(w, r, target, rest, creds, auth)
		return
	}

	cluster := name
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
		Transport: p.transport(cluster, creds),
		ModifyResponse: func(resp *http.Response) error {
			if resp != nil && resp.StatusCode == http.StatusUnauthorized {
				p.tokens.Delete(cluster)
			}
			return nil
		},
		ErrorHandler: proxyError,
	}
	_ = meta
	rp.ServeHTTP(w, r)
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

func (p *proxy) serveUpgrade(w http.ResponseWriter, r *http.Request, target *url.URL, rest string, creds kubeFile, auth string) {
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "upgrade not supported", http.StatusInternalServerError)
		return
	}
	up, err := p.dialUpstream(target, creds)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()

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
	client, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	go func() { _, _ = io.Copy(up, client) }()
	_, _ = io.Copy(client, up)
}

func (p *proxy) dialUpstream(target *url.URL, creds kubeFile) (net.Conn, error) {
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
	cfg := tlsConfig(creds)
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
// while its TLS settings stay the same. It speaks HTTP/2 to the API
// server, so every request and watch for one cluster shares a connection.
// Upgrades (exec, port-forward) do not use it: serveUpgrade dials its own
// HTTP/1.1 connection.
func (p *proxy) transport(cluster string, creds kubeFile) http.RoundTripper {
	key := transportKey(creds)
	p.trMu.Lock()
	defer p.trMu.Unlock()
	if ct, ok := p.trs[cluster]; ok {
		if ct.key == key {
			return ct.tr
		}
		ct.tr.CloseIdleConnections()
	}
	if p.trs == nil {
		p.trs = map[string]clusterTransport{}
	}
	tr := newUpstreamTransport(creds)
	p.trs[cluster] = clusterTransport{key: key, tr: tr}
	return tr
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

func newUpstreamTransport(creds kubeFile) *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = true
	tr.TLSClientConfig = tlsConfig(creds)
	tr.Proxy = http.ProxyFromEnvironment
	tr.ResponseHeaderTimeout = 0
	tr.DisableCompression = true
	return tr
}

func tlsConfig(creds kubeFile) *tls.Config {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if creds.Insecure {
		cfg.InsecureSkipVerify = true
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if path := os.Getenv("SSL_CERT_FILE"); path != "" {
		if pem, err := os.ReadFile(path); err == nil {
			pool.AppendCertsFromPEM(pem)
		}
	}
	if len(creds.CAData) > 0 {
		pool.AppendCertsFromPEM(creds.CAData)
	}
	cfg.RootCAs = pool
	if len(creds.CertData) > 0 && len(creds.KeyData) > 0 {
		if cert, err := tls.X509KeyPair(creds.CertData, creds.KeyData); err == nil {
			cfg.Certificates = []tls.Certificate{cert}
		}
	}
	return cfg
}

func (p *proxy) clock() time.Time {
	if p.now != nil {
		return p.now()
	}
	return time.Now()
}

func (p *proxy) authorize(ctx context.Context, cluster string, creds kubeFile) (string, error) {
	if creds.Token != "" {
		return creds.Token, nil
	}
	if creds.Exec == nil {
		return "", nil
	}
	if v, ok := p.tokens.Load(cluster); ok {
		if cached, _ := v.(cachedExec); cached.token != "" && p.tokenFresh(cached) {
			return cached.token, nil
		}
	}
	// One run per cluster: a client that opens many connections at once
	// (a cluster watcher's first lists) would otherwise start kubelogin
	// and az once per request.
	p.flightMu.Lock()
	if f, ok := p.flights[cluster]; ok {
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
	p.flights[cluster] = f
	p.flightMu.Unlock()
	// The fetch does not belong to the request that started it: it waits
	// for a slot and runs to the end even if that request gives up, so
	// the next request for the cluster finds the token cached.
	go func() {
		p.execOnce.Do(func() { p.execSlots = make(chan struct{}, maxExecRuns) })
		p.execSlots <- struct{}{}
		f.token, f.err = p.runExec(context.Background(), cluster, creds)
		<-p.execSlots
		p.flightMu.Lock()
		delete(p.flights, cluster)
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

// runExec gets the cluster's token from kubelogin and caches it. The
// arguments are kubed's own, built from the checked values of the stored
// exec entry; an entry kubed does not accept is not run.
func (p *proxy) runExec(ctx context.Context, cluster string, creds kubeFile) (token string, err error) {
	args, err := kubeloginArgs(creds.Exec)
	if err != nil {
		log.Printf("token for %s: sign-in command refused: %v", cluster, err)
		return "", errExecAtUse
	}
	if !isAKSServer(creds.Server) {
		log.Printf("token for %s: sign-in refused: the address is not an AKS address", cluster)
		return "", errNotAKSAtUse
	}
	start := time.Now()
	defer func() {
		// Never the token: the cluster, the tool, how long, and the error.
		if err != nil {
			log.Printf("token for %s: %s failed after %s: %v", cluster, kubeloginCommand, time.Since(start).Round(time.Millisecond), err)
		} else {
			log.Printf("token for %s: %s took %s", cluster, kubeloginCommand, time.Since(start).Round(time.Millisecond))
		}
	}()
	if !kubeloginPresent(p.run) {
		return "", fmt.Errorf("kubelogin is missing: add it from the Azure CLI tab")
	}
	// A nil env keeps kubed's own: nothing from the kubeconfig is added.
	stdout, _, err := p.run.Run(ctx, kubeloginCommand, args, nil, nil)
	if err != nil {
		return "", fmt.Errorf("exec credential: %w", err)
	}
	var doc struct {
		Status struct {
			Token               string `json:"token"`
			ExpirationTimestamp string `json:"expirationTimestamp"`
		} `json:"status"`
	}
	if err := json.Unmarshal(stdout, &doc); err != nil {
		return "", fmt.Errorf("exec credential reply: %w", err)
	}
	if doc.Status.Token == "" {
		return "", fmt.Errorf("exec credential returned no token")
	}
	cached := cachedExec{token: doc.Status.Token}
	if doc.Status.ExpirationTimestamp != "" {
		if exp, err := time.Parse(time.RFC3339, doc.Status.ExpirationTimestamp); err == nil {
			cached.exp = exp
		} else if exp, err := time.Parse(time.RFC3339Nano, doc.Status.ExpirationTimestamp); err == nil {
			cached.exp = exp
		}
	}
	p.tokens.Store(cluster, cached)
	return doc.Status.Token, nil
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
