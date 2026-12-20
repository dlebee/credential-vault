package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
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
		Transport: p.transport(creds),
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

func (p *proxy) transport(creds kubeFile) http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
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
	cmd := creds.Exec.Command
	if cmd == "" {
		return "", fmt.Errorf("exec credential has no command")
	}
	if i := strings.LastIndex(cmd, "/"); i >= 0 {
		cmd = cmd[i+1:]
	}
	if kubeconfigNeedsKubelogin(creds) && !kubeloginPresent(p.run) {
		return "", fmt.Errorf("kubelogin is missing: add it from the Azure CLI tab")
	}
	stdout, _, err := p.run.Run(ctx, cmd, creds.Exec.Args, execEnv(creds.Exec), nil)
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

func execEnv(ex *execCred) []string {
	env := os.Environ()
	for _, kv := range ex.Env {
		env = append(env, kv[0]+"="+kv[1])
	}
	return env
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
