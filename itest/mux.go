//go:build fakes

package itest

import (
	"bufio"
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
)

// muxCA is a test CA used by the github.com and AKS mux servers.
type muxCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
	pool *x509.CertPool
}

func newMuxCA() (*muxCA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "itest-mux"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &muxCA{cert: cert, key: key, pem: pemBytes, pool: pool}, nil
}

func (c *muxCA) leaf(host string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{host},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, c.cert.Raw}, PrivateKey: key}, nil
}

type tlsFront struct {
	ln   net.Listener
	addr string
	srv  *http.Server
}

func startTLSFront(ca *muxCA, host string, handler http.Handler) (*tlsFront, error) {
	leaf, err := ca.leaf(host)
	if err != nil {
		return nil, err
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{leaf}, MinVersion: tls.VersionTLS12})
	srv := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(tlsLn) }()
	return &tlsFront{ln: ln, addr: ln.Addr().String(), srv: srv}, nil
}

func (f *tlsFront) Close() {
	if f == nil {
		return
	}
	_ = f.srv.Close()
	_ = f.ln.Close()
}

// gitFarm is a real git smart-HTTP server plus a reverse proxy for the
// rest of github.com (device flow).
type gitFarm struct {
	root   string
	token  string
	reject *bool
	mu     sync.Mutex
}

func prepareGitFarm(dir string) error {
	if err := os.MkdirAll(filepath.Join(dir, "acme"), 0o700); err != nil {
		return err
	}
	bare := filepath.Join(dir, "acme", "widgets.git")
	if out, err := exec.Command("git", "init", "--bare", bare).CombinedOutput(); err != nil {
		return fmt.Errorf("git init --bare: %v\n%s", err, out)
	}
	work, err := os.MkdirTemp(dir, "seed")
	if err != nil {
		return err
	}
	run := func(args ...string) error {
		cmd := exec.Command("git", args...)
		cmd.Dir = work
		cmd.Env = append(os.Environ(),
			"GIT_AUTHOR_NAME=Lab",
			"GIT_AUTHOR_EMAIL=dev@example.com",
			"GIT_COMMITTER_NAME=Lab",
			"GIT_COMMITTER_EMAIL=dev@example.com",
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("git %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return nil
	}
	if err := run("init"); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(work, "README"), []byte("lab\n"), 0o600); err != nil {
		return err
	}
	if err := run("add", "README"); err != nil {
		return err
	}
	if err := run("commit", "-m", "seed"); err != nil {
		return err
	}
	if err := run("branch", "-M", "main"); err != nil {
		return err
	}
	if err := run("remote", "add", "origin", bare); err != nil {
		return err
	}
	if err := run("push", "origin", "main"); err != nil {
		return err
	}
	_ = exec.Command("git", "--git-dir", bare, "symbolic-ref", "HEAD", "refs/heads/main").Run()
	if out, err := exec.Command("git", "--git-dir", bare, "config", "http.receivepack", "true").CombinedOutput(); err != nil {
		return fmt.Errorf("git config http.receivepack: %v\n%s", err, out)
	}
	return nil
}

func (g *gitFarm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if isGitPath(r.URL.Path) {
		g.serveGit(w, r)
		return
	}
	http.NotFound(w, r)
}

func isGitPath(path string) bool {
	return strings.Contains(path, "/info/refs") ||
		strings.HasSuffix(path, "/git-upload-pack") ||
		strings.HasSuffix(path, "/git-receive-pack")
}

func (g *gitFarm) allowed(r *http.Request) bool {
	g.mu.Lock()
	reject := g.reject != nil && *g.reject
	token := g.token
	g.mu.Unlock()
	if reject {
		return false
	}
	auth := r.Header.Get("Authorization")
	if strings.HasPrefix(strings.ToLower(auth), "bearer ") && strings.TrimSpace(auth[7:]) == token {
		return true
	}
	if strings.HasPrefix(strings.ToLower(auth), "basic ") {
		raw, err := decodeBasic(strings.TrimSpace(auth[6:]))
		if err == nil && (raw == token || strings.HasSuffix(raw, ":"+token)) {
			return true
		}
	}
	return false
}

func decodeBasic(s string) (string, error) {
	b, err := decodeB64(s)
	return string(b), err
}

func (g *gitFarm) serveGit(w http.ResponseWriter, r *http.Request) {
	if !g.allowed(r) {
		w.Header().Set("WWW-Authenticate", `Basic realm="GitHub"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	path := r.URL.Path
	if !strings.HasSuffix(path, ".git") && !strings.Contains(path, ".git/") {
		// git clone https://github.com/acme/widgets.git becomes /acme/widgets.git/...
	}
	cmd := exec.Command("git", "http-backend")
	cmd.Env = append(os.Environ(),
		"GIT_PROJECT_ROOT="+g.root,
		"GIT_HTTP_EXPORT_ALL=1",
		"PATH_INFO="+path,
		"REQUEST_METHOD="+r.Method,
		"QUERY_STRING="+r.URL.RawQuery,
		"CONTENT_TYPE="+r.Header.Get("Content-Type"),
	)
	if r.Body != nil {
		cmd.Stdin = r.Body
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		http.Error(w, "git http-backend: "+err.Error()+" "+stderr.String(), http.StatusInternalServerError)
		return
	}
	reader := bufio.NewReader(&stdout)
	hdr := make(http.Header)
	status := http.StatusOK
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			http.Error(w, "git http-backend headers", http.StatusInternalServerError)
			return
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if strings.HasPrefix(line, "Status:") {
			fmt.Sscanf(strings.TrimSpace(strings.TrimPrefix(line, "Status:")), "%d", &status)
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if ok {
			hdr.Add(strings.TrimSpace(k), strings.TrimSpace(v))
		}
	}
	for k, vs := range hdr {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(status)
	_, _ = io.Copy(w, reader)
}

func githubMuxHandler(inet *inetfake.Internet, farm *gitFarm) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if farm != nil && isGitPath(r.URL.Path) {
			farm.ServeHTTP(w, r)
			return
		}
		proxyToInet(inet, "github.com", w, r)
	})
}

func proxyToInet(inet *inetfake.Internet, host string, w http.ResponseWriter, r *http.Request) {
	target := &url.URL{Scheme: "https", Host: host}
	rp := httputil.NewSingleHostReverseProxy(target)
	rp.Transport = inet.Transport()
	rp.ServeHTTP(w, r)
}

type aksFarm struct {
	token string
	inet  *inetfake.Internet
}

func (a *aksFarm) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	auth := r.Header.Get("Authorization")
	if strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")) != a.token && strings.TrimSpace(strings.TrimPrefix(auth, "bearer ")) != a.token {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}
	if isUpgrade(r) {
		hj, ok := w.(http.Hijacker)
		if !ok {
			http.Error(w, "upgrade not supported", http.StatusInternalServerError)
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
		_ = buf.Flush()
		_, _ = io.Copy(conn, io.MultiReader(buf, conn))
		return
	}
	proxyToInet(a.inet, inetfake.AKSHost, w, r)
}

func isUpgrade(r *http.Request) bool {
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		return true
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

func decodeB64(s string) ([]byte, error) {
	return b64Decode(s)
}
