package kvod

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// nameRE is a cluster's name: a path on the channel, a file's name, and the
// second half of a context's name.
var nameRE = regexp.MustCompile(`^[a-z0-9]([-a-z0-9.]{0,38}[a-z0-9])?$`)

const maxServers = 8

// saved is what is kept of a cluster on the vault's disk.
type saved struct {
	Name    string    `json:"name"`
	Servers []string  `json:"servers"` // host:port, each a control plane of the cluster
	CA      string    `json:"ca"`      // the pinned CA certificate, PEM
	User    string    `json:"user"`
	Admin   bool      `json:"admin,omitempty"`
	Role    string    `json:"role,omitempty"` // Kevaso: the one Kevaso Admin's invite gave, for the tab
	Access  string    `json:"access,omitempty"`
	Refresh string    `json:"refresh,omitempty"` // empty: the sign-in has ended
	Expires time.Time `json:"expires,omitzero"`
	Folder  string    `json:"folder,omitempty"`  // Kevaso Admin: the cluster folder last chosen for kvoadm
	Machine *machine  `json:"machine,omitempty"` // Kevaso Admin: the control plane it signed in through
}

// cluster is one the vault is, or was, signed in to.
type cluster struct {
	file string
	up   *upstream

	// tokenMu is held while the sign-in is renewed, ended or replaced: one
	// at a time, since each renewal ends the token before it.
	tokenMu sync.Mutex
	gone    bool

	mu    sync.Mutex
	s     saved
	fault string // how the last check failed
}

func (c *cluster) get() (saved, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.s, c.fault
}

// fingerprint is the pinned CA's, as a kvo login line has it.
func (c *cluster) fingerprint() string {
	s, _ := c.get()
	return pemFingerprint(s.CA)
}

func pemFingerprint(ca string) string {
	block, _ := pem.Decode([]byte(ca))
	if block == nil {
		return ""
	}
	return fingerprint(block.Bytes)
}

func fingerprint(der []byte) string {
	sum := sha256.Sum256(der)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func (c *cluster) setFault(text string) {
	c.mu.Lock()
	c.fault = text
	c.mu.Unlock()
}

// save writes s to the disk and then makes it the cluster's state.
func (c *cluster) save(s saved) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := writeFile(c.file, raw); err != nil {
		return err
	}
	c.mu.Lock()
	c.s = s
	c.mu.Unlock()
	return nil
}

// writeFile replaces path in one step, on the disk before it returns.
func writeFile(path string, raw []byte) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

func openCluster(file string, s saved, proxy func(*http.Request) (*url.URL, error)) (*cluster, error) {
	if !nameRE.MatchString(s.Name) || len(s.Servers) == 0 {
		return nil, errors.New("not a cluster")
	}
	up, err := newUpstream(s.Servers, []byte(s.CA), proxy)
	if err != nil {
		return nil, err
	}
	return &cluster{file: file, up: up, s: s}, nil
}

// upstream sends requests to one cluster and nowhere else: whatever address a
// request has, it goes to one of the cluster's control planes, over TLS 1.3
// that only the pinned CA vouches for.
type upstream struct {
	servers []string
	h2, h1  *http.Transport // h1 for upgrades, which HTTP/2 does not have
	at      atomic.Uint32   // the server that answered last
}

func newUpstream(servers []string, caPEM []byte, proxy func(*http.Request) (*url.URL, error)) (*upstream, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("the cluster's certificate authority could not be read")
	}
	return &upstream{servers: servers, h2: transport(&tls.Config{RootCAs: pool}, proxy, true), h1: transport(&tls.Config{RootCAs: pool}, proxy, false)}, nil
}

func transport(cfg *tls.Config, proxy func(*http.Request) (*url.URL, error), h2 bool) *http.Transport {
	cfg.MinVersion = tls.VersionTLS13
	t := &http.Transport{Proxy: proxy, TLSClientConfig: cfg, ForceAttemptHTTP2: h2, TLSHandshakeTimeout: 10 * time.Second, IdleConnTimeout: 90 * time.Second,
		// A control plane that went silent is found by pings, so a watch
		// does not wait on it.
		HTTP2: &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 10 * time.Second}}
	if !h2 {
		cfg.NextProtos = []string{"http/1.1"}
		t.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return t
}

// headerUnavailable is on the answer of a control plane that cannot serve.
const headerUnavailable = "Kevaso-Unavailable"

// keepOpen keeps a request's body usable for the next control plane.
type keepOpen struct{ io.Reader }

func (keepOpen) Close() error { return nil }

// RoundTrip sends the request to the control plane that answered last, and to
// the next one when no connection could be made. A request that was sent is
// never sent twice.
func (u *upstream) RoundTrip(req *http.Request) (*http.Response, error) {
	t := u.h2
	if req.Header.Get("Upgrade") != "" {
		t = u.h1
	}
	first := u.at.Load()
	var last error
	for i := range u.servers {
		at := (int(first) + i) % len(u.servers)
		var connected atomic.Bool
		out := req.Clone(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { connected.Store(true) }}))
		out.URL.Scheme, out.URL.Host, out.Host = "https", u.servers[at], u.servers[at]
		if req.Body != nil && req.Body != http.NoBody {
			out.Body = keepOpen{req.Body}
		}
		resp, err := t.RoundTrip(out)
		if err == nil && resp.StatusCode == http.StatusServiceUnavailable && resp.Header.Get(headerUnavailable) != "" && len(u.servers) > 1 {
			// It cannot serve now and did nothing: the next one, at once
			// when there is no body that was read already.
			u.at.Store(uint32((at + 1) % len(u.servers)))
			if i == len(u.servers)-1 || out.Body != nil && out.Body != http.NoBody {
				return resp, nil
			}
			_ = resp.Body.Close()
			continue
		}
		if err == nil {
			u.at.Store(uint32(at))
			return resp, nil
		}
		last = err
		if connected.Load() || req.Context().Err() != nil {
			break
		}
	}
	return nil, last
}

func (u *upstream) close() {
	u.h1.CloseIdleConnections()
	u.h2.CloseIdleConnections()
}

// client is for the daemon's own calls. It follows no redirect.
func (u *upstream) client() *http.Client {
	return &http.Client{Transport: u, Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// base is a placeholder: upstream decides where a request goes.
const base = "https://cluster"

// target is what a `kvo login` line names.
type target struct {
	Name        string   `json:"name"`
	Servers     []string `json:"servers"`
	fingerprint string
	user, role  string // who it must be, empty is anyone, and the role the invite gives
	ca          string // PEM, once the cluster has shown it
	machine     *machine
}

// parseLogin reads the line an administrator sends: kvo login SERVER[,SERVER…]
// --ca sha256:… name, when given, wins over --context.
func parseLogin(line, name string) (target, error) {
	var t target
	if strings.Contains(line, "kvi_") {
		return t, errors.New("paste only the kvo login line here: the app asks for the invite code itself")
	}
	words := strings.Fields(line)
	if len(words) > 0 && words[0] == "kvo" {
		words = words[1:]
	}
	if len(words) > 0 && words[0] == "login" {
		words = words[1:]
	}
	servers := ""
	for i := 0; i < len(words); i++ {
		flag, value, joined := strings.Cut(words[i], "=")
		if !strings.HasPrefix(flag, "-") {
			if servers != "" {
				return t, fmt.Errorf("%q is not part of a kvo login line", words[i])
			}
			servers = words[i]
			continue
		}
		if flag == "--no-browser" {
			continue
		}
		if !joined && i+1 < len(words) {
			i++
			value = words[i]
		}
		switch flag {
		case "--ca":
			t.fingerprint = strings.ToLower(value)
		case "--context":
			t.Name = value
		default:
			return t, fmt.Errorf("%q is not part of a kvo login line", flag)
		}
	}
	if servers == "" {
		return t, errors.New("paste the line your administrator sent: kvo login SERVER --ca sha256:…")
	}
	if sum, ok := strings.CutPrefix(t.fingerprint, "sha256:"); !ok || len(sum) != 2*sha256.Size || strings.Trim(sum, "0123456789abcdef") != "" {
		return t, errors.New("the line needs the cluster's fingerprint: --ca sha256:… with 64 digits")
	}
	for _, s := range strings.Split(servers, ",") {
		if s = strings.TrimSpace(s); s == "" {
			continue
		}
		host, err := parseServer(s)
		if err != nil {
			return t, err
		}
		if !slices.Contains(t.Servers, host) {
			t.Servers = append(t.Servers, host)
		}
	}
	if len(t.Servers) == 0 || len(t.Servers) > maxServers {
		return t, fmt.Errorf("the line must name 1 to %d servers", maxServers)
	}
	if name = strings.TrimSpace(name); name != "" {
		t.Name = name
	}
	if t.Name == "" {
		host, _, _ := net.SplitHostPort(t.Servers[0])
		t.Name = strings.ReplaceAll(host, ".", "-")
	}
	if !nameRE.MatchString(t.Name) {
		return t, errors.New("a cluster's name has at most 40 lowercase letters, digits, dots and dashes: give one in the second field")
	}
	return t, nil
}

// parseServer is a server of a kvo login line as host:port.
func parseServer(s string) (string, error) {
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return "", errors.New("a server must be https://HOST:PORT")
	}
	if a, err := netip.ParseAddr(u.Hostname()); err == nil && !a.Is4() {
		return "", errors.New("IPv6 addresses are not supported: use a name or an IPv4 address")
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return "", errors.New("a server must be https://HOST:PORT")
	}
	return net.JoinHostPort(strings.ToLower(u.Hostname()), port), nil
}

// caFor is for fetchCA.
const caFor = 30 * time.Second

// fetchCA gets the cluster's CA from the first server that answers, and
// takes it only when it is the one with the fingerprint. Nothing secret is
// sent: who answers is not known yet.
func fetchCA(ctx context.Context, t target, proxy func(*http.Request) (*url.URL, error)) (string, error) {
	tr := transport(&tls.Config{InsecureSkipVerify: true}, proxy, true) //nolint:gosec // checked by fingerprint below
	defer tr.CloseIdleConnections()
	hc := &http.Client{Transport: &upstream{servers: t.Servers, h2: tr, h1: tr}, Timeout: caFor, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/ca.crt", nil)
	if err != nil {
		return "", err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return "", errUnreachable
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", errUnreachable
	}
	if resp.StatusCode != http.StatusOK {
		return "", errors.New("that address does not answer like a Kevaso cluster")
	}
	return pinCA(raw, t.fingerprint)
}

// pinCA returns the one certificate with the fingerprint. A file with any
// other certificate in it is refused whole.
func pinCA(raw []byte, want string) (string, error) {
	var out string
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" || fingerprint(block.Bytes) != want {
			return "", errors.New("the cluster's certificate authority is not the one with that fingerprint: not signing in")
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return "", errors.New("the cluster's certificate authority could not be read")
		}
		out = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: block.Bytes}))
	}
	if out == "" {
		return "", errors.New("that address does not answer like a Kevaso cluster")
	}
	return out, nil
}
