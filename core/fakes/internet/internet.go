//go:build fakes

package internet

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrUnknownHost is returned by DialContext when the target is not one of
// Hosts on port 443.
var ErrUnknownHost = errors.New("unknown host")

// Config overrides the tokens a started Internet accepts.
// Zero values keep the Default* constants. An empty ARMToken means ARM uses
// the Entra token, which is what az does after device-code sign-in.
type Config struct {
	// GitHubToken authenticates api.github.com and git smart HTTP.
	GitHubToken string
	// EntraToken is the access token a completed device flow returns.
	EntraToken string
	// ARMToken authenticates management.azure.com. Empty uses the Entra token.
	ARMToken string
	// AKSToken authenticates the Kubernetes API and is written into AKS kubeconfigs.
	AKSToken string
	// DigitalOceanToken authenticates api.digitalocean.com.
	DigitalOceanToken string
	// LinodeToken authenticates api.linode.com.
	LinodeToken string
	// LinodeNoLKE makes the Linode token one without Kubernetes access:
	// the account still answers, the LKE endpoints answer 401 the way
	// api.linode.com does for a token that lacks the lke scope.
	LinodeNoLKE bool
	// AKSCA is the certificate authority written into AKS kubeconfigs, for
	// a test that serves the AKS host itself. Empty uses the fake's own.
	AKSCA []byte
}

func (c Config) githubToken() string { return orDefault(c.GitHubToken, DefaultGitHubToken) }
func (c Config) entraToken() string  { return orDefault(c.EntraToken, DefaultEntraToken) }
func (c Config) armToken() string    { return orDefault(c.ARMToken, c.entraToken()) }
func (c Config) aksToken() string    { return orDefault(c.AKSToken, DefaultAKSToken) }
func (c Config) doToken() string     { return orDefault(c.DigitalOceanToken, DefaultDigitalOceanToken) }
func (c Config) linodeToken() string { return orDefault(c.LinodeToken, DefaultLinodeToken) }

func orDefault(v, def string) string {
	if v != "" {
		return v
	}
	return def
}

type switches struct {
	reject atomic.Bool
	delay  atomic.Int64 // nanoseconds
	cut    atomic.Bool
}

type deviceFlow struct {
	mu       sync.Mutex
	approved bool
	clientID string
}

func (d *deviceFlow) begin(clientID string) {
	d.mu.Lock()
	d.approved = false
	if clientID != "" {
		d.clientID = clientID
	}
	d.mu.Unlock()
}

func (d *deviceFlow) approve() {
	d.mu.Lock()
	d.approved = true
	d.mu.Unlock()
}

func (d *deviceFlow) poll(code, want string) (approved bool, known bool, clientID string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if code == "" || code != want {
		return false, false, d.clientID
	}
	return d.approved, true, d.clientID
}

type connKey struct{}

// Internet is a set of TLS servers on the host names in Hosts.
// Create one with Start and call Close when the test is done.
// Methods on a nil Internet return an error and do not dial the real network.
type Internet struct {
	cfg        Config
	pool       *x509.CertPool
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caPEM      []byte
	sign       *ecdsa.PrivateKey
	addrs      map[string]string
	srvs       []*httptest.Server
	sw         map[string]*switches
	github     deviceFlow
	entra      deviceFlow
	cloudflare deviceFlow
	once       sync.Once
	noLKE      atomic.Bool
}

// Start generates a CA, serves every host in Hosts, and returns a dialer for them.
// Close the result when the test finishes.
func Start(cfg Config) (*Internet, error) {
	n, err := newInternet(cfg)
	if err != nil {
		return nil, err
	}
	if err := n.serveAll(); err != nil {
		n.Close()
		return nil, err
	}
	return n, nil
}

func newInternet(cfg Config) (*Internet, error) {
	caPEM, caCert, caKey, pool, err := newCA()
	if err != nil {
		return nil, err
	}
	sign, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("internet: entra signing key: %w", err)
	}
	return &Internet{
		cfg:    cfg,
		pool:   pool,
		caCert: caCert,
		caKey:  caKey,
		caPEM:  caPEM,
		sign:   sign,
		addrs:  map[string]string{},
		sw: map[string]*switches{
			ServiceAll:          {},
			ServiceGitHub:       {},
			ServiceEntra:        {},
			ServiceARM:          {},
			ServiceAKS:          {},
			ServiceDigitalOcean: {},
			ServiceLinode:       {},
			ServiceCloudflare:   {},
		},
	}, nil
}

func (n *Internet) serveAll() error {
	handlers := map[string]http.Handler{
		"github.com":                n.githubHandler(),
		"api.github.com":            n.githubAPIHandler(),
		"login.microsoftonline.com": n.entraHandler(),
		"management.azure.com":      n.armHandler(),
		AKSHost:                     n.aksHandler(),
		"api.digitalocean.com":      n.digitalOceanHandler(),
		"api.linode.com":            n.linodeHandler(),
		"api.cloudflare.com":        n.cloudflareHandler(),
		"dash.cloudflare.com":       n.cloudflareSignInHandler(),
	}
	for _, host := range hostNames() {
		h, ok := handlers[host]
		if !ok {
			return fmt.Errorf("internet: no handler for %s", host)
		}
		if err := n.serve(host, h); err != nil {
			return err
		}
	}
	return nil
}

func (n *Internet) serve(host string, handler http.Handler) error {
	leaf, err := newLeaf(host, n.caCert, n.caKey)
	if err != nil {
		return err
	}
	ts := httptest.NewUnstartedServer(handler)
	if ts.Listener != nil {
		_ = ts.Listener.Close()
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("internet: listen for %s: %w", host, err)
	}
	ts.Listener = ln
	ts.TLS = &tls.Config{Certificates: []tls.Certificate{leaf}}
	if ts.Config == nil {
		ts.Config = &http.Server{Handler: handler}
	}
	ts.Config.Handler = handler
	ts.Config.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, connKey{}, c)
	}
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.Config.ReadHeaderTimeout = 5 * time.Second
	ts.StartTLS()
	if ts.Listener == nil || ts.Listener.Addr() == nil {
		ts.Close()
		return fmt.Errorf("internet: %s has no listener address", host)
	}
	n.addrs[host] = ts.Listener.Addr().String()
	n.srvs = append(n.srvs, ts)
	return nil
}

// Close shuts down every server. It is safe to call more than once,
// including on a nil Internet.
func (n *Internet) Close() error {
	if n == nil {
		return nil
	}
	n.once.Do(func() {
		for _, s := range n.srvs {
			s.Close()
		}
	})
	return nil
}

// DialContext dials a name in Hosts on port 443 through the matching local server.
// network must be tcp, tcp4, or tcp6. Unknown names and other ports return ErrUnknownHost.
func (n *Internet) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	if ctx == nil {
		return nil, fmt.Errorf("internet: dial %s: nil context", addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("internet: dial %s: %w", addr, err)
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if port != "443" || n == nil || n.addrs == nil {
		return nil, fmt.Errorf("internet: dial %s: %w", addr, ErrUnknownHost)
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("internet: dial %s %s: unsupported network", network, addr)
	}
	backend, ok := n.addrs[host]
	if !ok {
		return nil, fmt.Errorf("internet: dial %s: %w", addr, ErrUnknownHost)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, backend)
	if err != nil {
		return nil, fmt.Errorf("internet: dial %s: %w", addr, err)
	}
	return conn, nil
}

// CertPool returns a copy of the CA pool that signed every server certificate.
// Installing it on an http.Client lets that client verify the fake names.
// A nil Internet returns a nil pool.
func (n *Internet) CertPool() *x509.CertPool {
	if n == nil || n.pool == nil {
		return nil
	}
	return n.pool.Clone()
}

// CACertPEM is the PEM encoding of the CA that signed the server certificates.
// Kubeconfigs embed this as certificate-authority-data.
func (n *Internet) CACertPEM() []byte {
	if n == nil || len(n.caPEM) == 0 {
		return nil
	}
	out := make([]byte, len(n.caPEM))
	copy(out, n.caPEM)
	return out
}

// Transport returns an http.Transport that dials this Internet and trusts its CA.
// Proxying is disabled so HTTPS_PROXY cannot send the request off the machine.
func (n *Internet) Transport() *http.Transport {
	pool := n.CertPool()
	return &http.Transport{
		// A nil Proxy would mean ProxyFromEnvironment, which can leave the machine.
		Proxy:       func(*http.Request) (*url.URL, error) { return nil, nil },
		DialContext: n.DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		},
	}
}

// Client returns an http.Client that dials this Internet and trusts its CA.
// The client has no timeout; a test that needs one sets Client.Timeout.
// A nil Internet returns a client whose requests fail, and does not use the real network.
func (n *Internet) Client() *http.Client {
	if n == nil || n.pool == nil {
		return &http.Client{Transport: brokenTransport{}}
	}
	return &http.Client{Transport: n.Transport()}
}

type brokenTransport struct{}

func (brokenTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("internet: nil")
}

// SetLinodeNoLKE makes the Linode token one without Kubernetes access, as
// Config.LinodeNoLKE does, from now on.
func (n *Internet) SetLinodeNoLKE(on bool) error {
	if n == nil {
		return errors.New("internet: nil")
	}
	n.noLKE.Store(on)
	return nil
}

// SetRejectTokens makes authenticated calls to service answer 401, including
// calls that present the configured token. service is a Service* constant.
// Device-code and token endpoints stay up, so a test can still complete a sign-in.
func (n *Internet) SetRejectTokens(service string, on bool) error {
	sw, err := n.switches(service)
	if err != nil {
		return err
	}
	sw.reject.Store(on)
	return nil
}

// SetDelay waits d before answering requests to service. The wait stops if the
// request is cancelled. Zero clears that service's delay. A negative d is an error.
// A per-service delay, when set, is used instead of the ServiceAll delay.
func (n *Internet) SetDelay(service string, d time.Duration) error {
	if d < 0 {
		return fmt.Errorf("internet: negative delay %s", d)
	}
	sw, err := n.switches(service)
	if err != nil {
		return err
	}
	sw.delay.Store(int64(d))
	return nil
}

// SetCloseMidStream makes the AKS watch close the connection after the first event
// when service is ServiceAKS or ServiceAll. Other services have no long-lived stream,
// so the switch is recorded and does not change their responses.
func (n *Internet) SetCloseMidStream(service string, on bool) error {
	sw, err := n.switches(service)
	if err != nil {
		return err
	}
	sw.cut.Store(on)
	return nil
}

// ApproveGitHub makes the current GitHub device flow succeed on the next poll.
// A later call to the device-code endpoint starts a new flow and returns to pending.
func (n *Internet) ApproveGitHub() error {
	if n == nil {
		return errors.New("internet: nil")
	}
	n.github.approve()
	return nil
}

// ApproveEntra makes the current Entra device flow succeed on the next poll.
// A later call to the device-code endpoint starts a new flow and returns to pending.
func (n *Internet) ApproveEntra() error {
	if n == nil {
		return errors.New("internet: nil")
	}
	n.entra.approve()
	return nil
}

// ApproveCloudflare makes the current Cloudflare device flow succeed on the
// next poll. A later call to the device-code endpoint starts a new flow.
func (n *Internet) ApproveCloudflare() error {
	if n == nil {
		return errors.New("internet: nil")
	}
	n.cloudflare.approve()
	return nil
}

func (n *Internet) switches(service string) (*switches, error) {
	if n == nil || n.sw == nil {
		return nil, errors.New("internet: nil")
	}
	sw, ok := n.sw[service]
	if !ok {
		return nil, fmt.Errorf("internet: unknown service %q", service)
	}
	return sw, nil
}

func (n *Internet) rejected(service string) bool {
	if n == nil || n.sw == nil {
		return true
	}
	if sw := n.sw[service]; sw != nil && sw.reject.Load() {
		return true
	}
	if sw := n.sw[ServiceAll]; sw != nil && sw.reject.Load() {
		return true
	}
	return false
}

func (n *Internet) delayFor(service string) time.Duration {
	if n == nil || n.sw == nil {
		return 0
	}
	if sw := n.sw[service]; sw != nil {
		if d := sw.delay.Load(); d > 0 {
			return time.Duration(d)
		}
	}
	if sw := n.sw[ServiceAll]; sw != nil {
		return time.Duration(sw.delay.Load())
	}
	return 0
}

func (n *Internet) cut(service string) bool {
	if n == nil || n.sw == nil {
		return false
	}
	if sw := n.sw[service]; sw != nil && sw.cut.Load() {
		return true
	}
	if sw := n.sw[ServiceAll]; sw != nil && sw.cut.Load() {
		return true
	}
	return false
}

func closeConn(w http.ResponseWriter, r *http.Request) {
	if r != nil {
		if c, ok := r.Context().Value(connKey{}).(net.Conn); ok && c != nil {
			_ = c.Close()
			return
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		return
	}
	c, _, err := hj.Hijack()
	if err != nil || c == nil {
		return
	}
	_ = c.Close()
}

func newCA() (pemBytes []byte, cert *x509.Certificate, key *ecdsa.PrivateKey, pool *x509.CertPool, err error) {
	key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("internet: CA key: %w", err)
	}
	serial, err := randSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "credential-vault test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("internet: create CA: %w", err)
	}
	cert, err = x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("internet: parse CA: %w", err)
	}
	pemBytes = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	pool = x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, nil, nil, nil, errors.New("internet: CA was not added to the pool")
	}
	return pemBytes, cert, key, pool, nil
}

func newLeaf(host string, ca *x509.Certificate, caKey *ecdsa.PrivateKey) (tls.Certificate, error) {
	if ca == nil || caKey == nil {
		return tls.Certificate{}, fmt.Errorf("internet: leaf for %s: nil CA", host)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("internet: leaf key for %s: %w", host, err)
	}
	serial, err := randSerial()
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, key.Public(), caKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("internet: leaf cert for %s: %w", host, err)
	}
	return tls.Certificate{
		Certificate: [][]byte{der, ca.Raw},
		PrivateKey:  key,
	}, nil
}

func randSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("internet: serial: %w", err)
	}
	return serial, nil
}
