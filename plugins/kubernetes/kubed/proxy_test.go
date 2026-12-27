package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A token long enough to be looked for in answers.
const (
	prodToken  = "prod-token-0123456789abcdef"
	otherToken = "other-token-0123456789abcdef"
)

// seenPaths records the requests an upstream API server was sent.
type seenPaths struct {
	mu   sync.Mutex
	reqs []string
}

func (s *seenPaths) add(r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cn := ""
	if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
		cn = r.TLS.PeerCertificates[0].Subject.CommonName
	}
	s.reqs = append(s.reqs, fmt.Sprintf("%s %s auth=%q as=%q cert=%q", r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"), r.Header.Get("Impersonate-User"), cn))
}

func (s *seenPaths) all() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.reqs, "\n")
}

// noFollow is a caller that shows a redirect instead of following it.
var noFollow = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func doRequest(t *testing.T, c *http.Client, method, url string) (*http.Response, string) {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// issuingRunner is a vault whose kubelogin gives a new token at each run.
type issuingRunner struct {
	recordRunner
	n    atomic.Int32
	hold chan struct{} // when set, a run waits for it
}

func (r *issuingRunner) Run(ctx context.Context, name string, args, env []string, stdin []byte) ([]byte, []byte, error) {
	_, _, _ = r.recordRunner.Run(ctx, name, args, env, stdin)
	if r.hold != nil {
		<-r.hold
	}
	exp := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	return []byte(fmt.Sprintf(`{"status":{"token":"issued-token-number-%d","expirationTimestamp":%q}}`, r.n.Add(1), exp)), nil, nil
}

func aksKubeconfig(server string) string {
	return execKubeconfig(server, "kubelogin", "get-token", "--login", "azurecli", "--server-id", aksServerID)
}

func removeByRPC(t *testing.T, d *daemon, names ...string) {
	t.Helper()
	params, _ := json.Marshal(map[string]any{"names": names})
	if _, rpcErr := d.removeClusters(params); rpcErr != nil {
		t.Fatal(rpcErr.Message)
	}
}

// A cached exec token belongs to the cluster it was fetched for. A new
// cluster that takes a removed cluster's name runs its own sign-in and is
// never sent the first one's token.
func TestCachedTokenIsNotSentToANewClusterOfTheSameName(t *testing.T) {
	var firstSeen, secondSeen seenRequests
	first, second := firstSeen.server(t), secondSeen.server(t)
	run := &issuingRunner{}
	d, front := importDaemon(t, run)

	if err := importFile(d, "aks", aksKubeconfig(aksAddress(t, first))); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/aks/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	// Removed in the store only: the cache entry is still there, and it
	// is not this cluster's.
	if err := d.store.remove([]string{"aks"}); err != nil {
		t.Fatal(err)
	}
	if err := importFile(d, "aks", aksKubeconfig(aksAddress(t, second))); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/aks/api"); !strings.HasPrefix(got, "200") {
		t.Fatal(got)
	}
	if firstSeen.all() != "Bearer issued-token-number-1" || secondSeen.all() != "Bearer issued-token-number-2" {
		t.Fatalf("first cluster was sent %q, second %q", firstSeen.all(), secondSeen.all())
	}
	if n := len(run.ran()); n != 2 {
		t.Fatalf("kubelogin ran %d times, want once per cluster", n)
	}
}

// Removing a cluster drops its cached token, also when the same cluster
// is added again, and a sign-in that was still running at the removal
// does not put its token back.
func TestRemoveDropsTheCachedToken(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	run := &issuingRunner{}
	d, front := importDaemon(t, run)
	kube := aksKubeconfig(aksAddress(t, upstream))

	if err := importFile(d, "aks", kube); err != nil {
		t.Fatal(err)
	}
	getStatus(t, front.URL+"/aks/api")
	getStatus(t, front.URL+"/aks/api")
	if n := len(run.ran()); n != 1 {
		t.Fatalf("kubelogin ran %d times for two requests, want 1", n)
	}
	removeByRPC(t, d, "aks")
	if err := importFile(d, "aks", kube); err != nil {
		t.Fatal(err)
	}
	getStatus(t, front.URL+"/aks/api")
	if n := len(run.ran()); n != 2 {
		t.Fatalf("kubelogin ran %d times, want 2: the removed cluster's token was kept", n)
	}

	// A sign-in that is running while its cluster is removed.
	run.hold = make(chan struct{})
	removeByRPC(t, d, "aks")
	if err := importFile(d, "aks", kube); err != nil {
		t.Fatal(err)
	}
	done := make(chan string, 1)
	go func() { done <- getStatus(t, front.URL+"/aks/api") }()
	for len(run.ran()) < 3 {
		time.Sleep(5 * time.Millisecond)
	}
	removeByRPC(t, d, "aks")
	close(run.hold)
	<-done
	run.hold = nil
	if err := importFile(d, "aks", kube); err != nil {
		t.Fatal(err)
	}
	getStatus(t, front.URL+"/aks/api")
	if n := len(run.ran()); n != 4 {
		t.Fatalf("kubelogin ran %d times, want 4: a token fetched for the removed cluster was kept", n)
	}
}

// testCert makes a certificate for 127.0.0.1: a certificate authority,
// or a server certificate signed by parent.
func testCert(t *testing.T, cn string, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (cert *x509.Certificate, key *ecdsa.PrivateKey, certPEM, keyPEM []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: parent == nil, BasicConstraintsValid: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	if parent == nil {
		parent, parentKey = tpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	if cert, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func caKubeconfig(server, token string, caPEM []byte) string {
	ca := ""
	if caPEM != nil {
		ca = "    certificate-authority-data: " + base64.StdEncoding.EncodeToString(caPEM) + "\n"
	}
	return "clusters:\n- name: c\n  cluster:\n" + ca + "    server: " + server + "\nusers:\n- name: u\n  user:\n    token: " + token + "\n"
}

// A kubeconfig that names the cluster's certificate authority is checked
// against that authority only. A server whose certificate comes from one
// of the system's roots is not the cluster, and is sent nothing.
func TestOnlyTheKubeconfigCAIsTrustedForItsCluster(t *testing.T) {
	publicCA, publicKey, publicPEM, _ := testCert(t, "a-public-ca", nil, nil)
	_, _, clusterPEM, _ := testCert(t, "the-cluster-ca", nil, nil)
	_, _, leafPEM, leafKey := testCert(t, "someone-on-the-path", publicCA, publicKey)
	pair, err := tls.X509KeyPair(leafPEM, leafKey)
	if err != nil {
		t.Fatal(err)
	}
	// The vault's system roots hold the public authority.
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, publicPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", roots)

	var seen seenRequests
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.mu.Lock()
		seen.auth = append(seen.auth, r.Header.Get("Authorization"))
		seen.mu.Unlock()
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{pair}}
	srv.StartTLS()
	defer srv.Close()

	d, front := importDaemon(t, &recordRunner{})
	if err := importFile(d, "pinned", caKubeconfig(srv.URL, prodToken, clusterPEM)); err != nil {
		t.Fatal(err)
	}
	if got := getStatus(t, front.URL+"/pinned/api"); !strings.HasPrefix(got, "502") {
		t.Fatalf("a certificate from a system root was accepted beside the cluster's own authority: %s", got)
	}
	if seen.all() != "" {
		t.Fatalf("the server was sent %q", seen.all())
	}

	// The same server is reached when the kubeconfig names its authority,
	// and when it names none (the system's roots, as before).
	if err := importFile(d, "own-ca", caKubeconfig(srv.URL, prodToken, publicPEM)); err != nil {
		t.Fatal(err)
	}
	if err := importFile(d, "no-ca", caKubeconfig(srv.URL, prodToken, nil)); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"own-ca", "no-ca"} {
		if got := getStatus(t, front.URL+"/"+name+"/api"); !strings.HasPrefix(got, "200") {
			t.Fatalf("%s: %s", name, got)
		}
	}
}

// A certificate authority kubed cannot read is an error, not a reason to
// trust the system's roots: nothing is stored at import, and a cluster
// stored earlier answers 502 without a sign-in run or a request sent.
func TestUnreadableCAIsRefused(t *testing.T) {
	var seen seenRequests
	upstream := seen.server(t)
	routeLocal(t, upstream)
	run := &recordRunner{}
	d, front := importDaemon(t, run)
	notACert := []byte("-----BEGIN CERTIFICATE-----\nbm90IGEgY2VydGlmaWNhdGU=\n-----END CERTIFICATE-----\n")

	for name, ca := range map[string][]byte{"not PEM": []byte("the cluster's CA"), "PEM with no certificate in it": notACert} {
		kube := caKubeconfig(upstream.URL, prodToken, ca)
		err := importFile(d, "bad", kube)
		if err == nil || !strings.Contains(err.Error(), "certificate authority in this kubeconfig cannot be read") {
			t.Fatalf("%s: import: %v", name, err)
		}
		if err := d.store.put(clusterMeta{Name: "bad", Server: upstream.URL}, []byte(kube)); err == nil {
			t.Fatalf("%s: put accepted it", name)
		}
	}
	if got := d.store.list(); len(got) != 0 {
		t.Fatalf("stored %v", got)
	}

	// Stored by an earlier version, with a token and with an AKS sign-in.
	writeStored(t, d.store, clusterMeta{Name: "old", Server: upstream.URL}, caKubeconfig(upstream.URL, prodToken, notACert))
	aks := aksAddress(t, upstream)
	withCA := strings.Replace(aksKubeconfig(aks), "    insecure-skip-tls-verify: true\n",
		"    insecure-skip-tls-verify: true\n    certificate-authority-data: "+base64.StdEncoding.EncodeToString(notACert)+"\n", 1)
	writeStored(t, d.store, clusterMeta{Name: "old-aks", Server: aks}, withCA)
	for _, path := range []string{"/old/api", "/old-aks/api"} {
		got := getStatus(t, front.URL+path)
		if !strings.HasPrefix(got, "502") || !strings.Contains(got, "certificate authority cannot be read: remove it and add it again") {
			t.Fatalf("%s: %s", path, got)
		}
	}
	// The same for an upgrade request.
	req, _ := http.NewRequest(http.MethodGet, front.URL+"/old/api", nil)
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "websocket")
	resp, err := http.DefaultTransport.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("upgrade: %d", resp.StatusCode)
	}
	if ran := run.ran(); len(ran) != 0 {
		t.Fatalf("ran %q", ran)
	}
	if seen.all() != "" {
		t.Fatalf("the server was sent %q", seen.all())
	}
}

func TestChannelLocation(t *testing.T) {
	target, _ := url.Parse("https://api.lab.example:6443")
	based, _ := url.Parse("https://rancher.example/k8s/clusters/c-1")
	sent := func(target *url.URL, rest string) *url.URL {
		u := *target
		u.Path = joinURLPath(target.Path, rest)
		return &u
	}
	for _, tc := range []struct {
		name     string
		target   *url.URL
		rest     string
		location string
		want     string // "" means refused
	}{
		{"path", target, "/api/v1/namespaces/n/pods/p/proxy", "/api/v1/namespaces/n/pods/p/proxy/", "/lab/api/v1/namespaces/n/pods/p/proxy/"},
		{"path and query", target, "/a", "/b?x=1&y=%2F#top", "/lab/b?x=1&y=%2F#top"},
		{"relative to the request", target, "/api/v1/pods/p/proxy", "proxy/", "/lab/api/v1/pods/p/proxy/"},
		{"relative with dots", target, "/api/v1/a/b", "../c", "/lab/api/v1/c"},
		{"the cluster's own address", target, "/a", "https://api.lab.example:6443/version", "/lab/version"},
		{"the cluster's own address in capitals", target, "/a", "https://API.lab.example:6443/version", "/lab/version"},
		{"encoded slash kept", target, "/a", "/api/v1/x%2Fy", "/lab/api/v1/x%2Fy"},
		{"root", target, "/a", "/", "/lab/"},
		{"under the base path", based, "/api", "/k8s/clusters/c-1/version", "/lab/version"},
		{"the base path itself", based, "/api", "/k8s/clusters/c-1", "/lab/"},
		{"default port written out", based, "/api", "https://rancher.example:443/k8s/clusters/c-1/x", "/lab/x"},

		// What looks like another cluster's path is a path of this cluster.
		{"another cluster's name", target, "/a", "/prod/api/v1/namespaces/payments", "/lab/prod/api/v1/namespaces/payments"},
		{"two slashes", target, "/a", "//prod/api", ""},
		{"dots resolved before the prefix", target, "/a", "/x/../../prod/api", "/lab/prod/api"},

		{"another host", target, "/a", "https://other.example/api", ""},
		{"another port", target, "/a", "https://api.lab.example/api", ""},
		{"another scheme", target, "/a", "http://api.lab.example:6443/api", ""},
		{"the channel", target, "/a", "https://127.0.0.1:50443/prod/api", ""},
		{"a user part", target, "/a", "https://u@api.lab.example:6443/api", ""},
		{"encoded dots", target, "/a", "/x/%2e%2e/%2e%2e/prod/api", ""},
		{"backslash", target, "/a", `/x\..\..\prod/api`, ""},
		{"outside the base path", based, "/api", "/dashboard/auth/login", ""},
		{"beside the base path", based, "/api", "/k8s/clusters/c-10/version", ""},
		{"not a URL", target, "/a", "https://%zz/", ""},
		{"another kind of URL", target, "/a", "mailto:someone@example.com", ""},
	} {
		got, err := channelLocation("lab", tc.target, sent(tc.target, tc.rest), tc.location)
		if tc.want == "" {
			if err == nil {
				t.Errorf("%s: %q was passed back as %q, want it refused", tc.name, tc.location, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("%s: %q gave %q %v, want %q", tc.name, tc.location, got, err, tc.want)
		}
	}
}

// A cluster cannot send the caller to another cluster of the vault. Its
// redirect is followed, if at all, under its own path, where kubed adds
// its own credentials and no other's.
func TestRedirectCannotLeaveItsCluster(t *testing.T) {
	var prodSeen, otherSeen seenPaths
	prod := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { prodSeen.add(r) }))
	defer prod.Close()
	var location atomic.Value
	other := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherSeen.add(r)
		if strings.HasPrefix(r.URL.Path, "/redirect") {
			w.Header().Set("Location", location.Load().(string))
			w.WriteHeader(http.StatusTemporaryRedirect)
		}
	}))
	defer other.Close()
	d, front := importDaemon(t, &recordRunner{})
	if err := importFile(d, "prod", sampleKubeconfig(prod.URL, prodToken, pemCert(t, prod))); err != nil {
		t.Fatal(err)
	}
	if err := importFile(d, "other", sampleKubeconfig(other.URL, otherToken, pemCert(t, other))); err != nil {
		t.Fatal(err)
	}

	// Followed as kubectl would: the request stays in "other".
	location.Store("/prod/api/v1/namespaces/payments")
	resp, _ := doRequest(t, http.DefaultClient, http.MethodDelete, front.URL+"/other/redirect")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(otherSeen.all(), `DELETE /prod/api/v1/namespaces/payments auth="Bearer `+otherToken+`"`) {
		t.Fatalf("the redirect was not followed inside its cluster:\n%s", otherSeen.all())
	}

	// Refused: the channel's own address, prod's address, a way round the prefix.
	for _, loc := range []string{
		front.URL + "/prod/api/v1/namespaces/payments",
		prod.URL + "/api/v1/namespaces/payments",
		"//" + strings.TrimPrefix(front.URL, "http://") + "/prod/api",
		"/x/%2e%2e/%2e%2e/prod/api",
	} {
		location.Store(loc)
		resp, body := doRequest(t, http.DefaultClient, http.MethodDelete, front.URL+"/other/redirect")
		if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "redirects to an address outside this cluster") {
			t.Fatalf("%s: %d %s", loc, resp.StatusCode, body)
		}
	}
	if prodSeen.all() != "" {
		t.Fatalf("prod was sent:\n%s", prodSeen.all())
	}
}

// A redirect the API server sends inside the cluster (a proxy path that
// needs its last slash) comes back under the cluster's path, so the
// caller's next request reaches the same cluster.
func TestRedirectInsideTheClusterIsFollowed(t *testing.T) {
	var seen seenPaths
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		if r.URL.Path == "/api/v1/namespaces/n/services/web/proxy" {
			http.Redirect(w, r, r.URL.Path+"/?page=2", http.StatusMovedPermanently)
			return
		}
		if r.URL.Path == "/" {
			http.Redirect(w, r, "/version", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, "the page")
	}))
	defer upstream.Close()
	d, front := importDaemon(t, &recordRunner{})
	if err := importFile(d, "lab", sampleKubeconfig(upstream.URL, prodToken, pemCert(t, upstream))); err != nil {
		t.Fatal(err)
	}
	resp, _ := doRequest(t, noFollow, http.MethodGet, front.URL+"/lab/api/v1/namespaces/n/services/web/proxy")
	if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusMovedPermanently || got != "/lab/api/v1/namespaces/n/services/web/proxy/?page=2" {
		t.Fatalf("%d Location %q", resp.StatusCode, got)
	}
	resp, body := doRequest(t, http.DefaultClient, http.MethodGet, front.URL+"/lab/api/v1/namespaces/n/services/web/proxy")
	if resp.StatusCode != http.StatusOK || body != "the page" {
		t.Fatalf("followed: %d %q", resp.StatusCode, body)
	}
	if !strings.Contains(seen.all(), `GET /api/v1/namespaces/n/services/web/proxy/?page=2 auth="Bearer `+prodToken+`"`) {
		t.Fatalf("the cluster saw:\n%s", seen.all())
	}

	// The cluster named in the header, with no path: its redirect comes
	// back under the cluster's path too.
	req, _ := http.NewRequest(http.MethodGet, front.URL+"/", nil)
	req.Header.Set("X-Cv-Cluster", "lab")
	hresp, err := noFollow.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	hresp.Body.Close()
	if got := hresp.Header.Get("Location"); hresp.StatusCode != http.StatusFound || got != "/lab/version" {
		t.Fatalf("header request: %d Location %q", hresp.StatusCode, got)
	}
}

// routeLocal lets upgrade requests reach srv: kubed dials those through
// the vault's HTTPS proxy, 127.0.0.1 included.
func routeLocal(t *testing.T, srv *httptest.Server) {
	t.Helper()
	addr := srv.Listener.Addr().String()
	routeUpstream(t, addr, func() (net.Conn, error) { return net.Dial("tcp", addr) })
}

// rawRequest writes one request on c and reads its answer.
func rawRequest(t *testing.T, c net.Conn, br *bufio.Reader, req string) (*http.Response, string, error) {
	t.Helper()
	if _, err := io.WriteString(c, req); err != nil {
		return nil, "", err
	}
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b), nil
}

// An upgrade request the cluster does not answer with 101 gets that
// answer and a closed connection. A second request written on the same
// connection is not passed to the cluster with the vault's identity and
// the caller's own Impersonate-User.
func TestNoRawPipeWithoutSwitchingProtocols(t *testing.T) {
	var seen seenPaths
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"gitVersion":"v1.39.2"}`)
	}))
	upstream.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert}
	upstream.StartTLS()
	defer upstream.Close()
	routeLocal(t, upstream)
	_, _, certPEM, keyPEM := testCert(t, "vault-admin", nil, nil)
	b64 := base64.StdEncoding.EncodeToString
	d, front := importDaemon(t, &recordRunner{})
	err := importFile(d, "k", "clusters:\n- name: c\n  cluster:\n    insecure-skip-tls-verify: true\n    server: "+upstream.URL+
		"\nusers:\n- name: u\n  user:\n    client-certificate-data: "+b64(certPEM)+"\n    client-key-data: "+b64(keyPEM)+"\n")
	if err != nil {
		t.Fatal(err)
	}

	c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(c)
	resp, body, err := rawRequest(t, c, br, "GET /k/version HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nImpersonate-User: first\r\n\r\n")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || body != `{"gitVersion":"v1.39.2"}` || !resp.Close {
		t.Fatalf("first answer: %d %q close=%v", resp.StatusCode, body, resp.Close)
	}
	// What a caller writes next is not for the cluster's connection.
	_, _, err = rawRequest(t, c, br, "GET /api/v1/secrets HTTP/1.1\r\nHost: x\r\nImpersonate-User: someone-else\r\n\r\n")
	if err == nil {
		t.Fatal("the connection took a second request after an upgrade the cluster refused")
	}
	if got, want := seen.all(), `GET /version auth="" as="" cert="vault-admin"`; got != want {
		t.Fatalf("the cluster saw:\n%s\nwant only:\n%s", got, want)
	}
}

// exec, attach and port-forward: once the cluster answers 101 the two
// sides are joined, and bytes go both ways.
func TestUpgradeIsJoinedAfterSwitchingProtocols(t *testing.T) {
	var seen seenPaths
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen.add(r)
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		// The answer and the stream's first bytes in one write.
		_, _ = buf.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nX-Stream-Protocol-Version: v4.channel.k8s.io\r\n\r\nhello ")
		_ = buf.Flush()
		line, _ := buf.ReadString('\n')
		_, _ = buf.WriteString("you said " + line)
		_ = buf.Flush()
	}))
	defer upstream.Close()
	routeLocal(t, upstream)
	d, front := importDaemon(t, &recordRunner{})
	if err := importFile(d, "lab", sampleKubeconfig(upstream.URL, prodToken, pemCert(t, upstream))); err != nil {
		t.Fatal(err)
	}
	c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "POST /lab/api/v1/namespaces/n/pods/p/exec?command=sh HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: SPDY/3.1\r\nAuthorization: Bearer forged\r\nImpersonate-User: someone-else\r\nContent-Length: 0\r\n\r\n")
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "SPDY/3.1" || resp.Header.Get("X-Stream-Protocol-Version") != "v4.channel.k8s.io" {
		t.Fatalf("answer: %d %v", resp.StatusCode, resp.Header)
	}
	_, _ = io.WriteString(c, "ping\n")
	rest, _ := io.ReadAll(br)
	if string(rest) != "hello you said ping\n" {
		t.Fatalf("stream: %q", rest)
	}
	if got, want := seen.all(), `POST /api/v1/namespaces/n/pods/p/exec?command=sh auth="Bearer `+prodToken+`" as="" cert=""`; got != want {
		t.Fatalf("the cluster saw:\n%s", got)
	}
}

// Only the methods the Kubernetes API uses are passed on. Any other is
// refused before the cluster's sign-in is used or its server reached.
func TestOtherMethodsAreRefused(t *testing.T) {
	var seen seenPaths
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen.add(r) }))
	defer upstream.Close()
	run := &issuingRunner{}
	d, front := importDaemon(t, run)
	if err := importFile(d, "lab", sampleKubeconfig(upstream.URL, prodToken, pemCert(t, upstream))); err != nil {
		t.Fatal(err)
	}
	if err := importFile(d, "aks", aksKubeconfig(aksAddress(t, upstream))); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodTrace, "PROPFIND", "TRACK", "get"} {
		for _, cluster := range []string{"lab", "aks", "no-such-cluster"} {
			resp, _ := doRequest(t, noFollow, method, front.URL+"/"+cluster+"/api")
			if resp.StatusCode != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s: %d", method, cluster, resp.StatusCode)
			}
		}
	}
	// CONNECT has no path of its own.
	c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	_, _ = io.WriteString(c, "CONNECT lab:443 HTTP/1.1\r\nHost: lab:443\r\nX-Cv-Cluster: lab\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("CONNECT: %d", resp.StatusCode)
	}
	if seen.all() != "" || len(run.ran()) != 0 {
		t.Fatalf("the cluster saw:\n%s\nran %q", seen.all(), run.ran())
	}
	for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete, http.MethodOptions} {
		if resp, _ := doRequest(t, noFollow, method, front.URL+"/lab/api"); resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d", method, resp.StatusCode)
		}
	}
}

// An answer that holds the token kubed added is not passed back: in a
// header, or in a short JSON or text body. The refusal does not hold the
// token either.
func TestAnswerHoldingTheTokenIsRefused(t *testing.T) {
	big := strings.Repeat(`{"metadata":{"name":"a-pod-with-a-long-name"}},`, 6000) // about 280 KiB
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/header":
			w.Header().Set("X-Request-Authorization", auth)
		case "/challenge":
			w.Header().Set("Www-Authenticate", `Bearer error="invalid_token", token="`+strings.TrimPrefix(auth, "Bearer ")+`"`)
			w.WriteHeader(http.StatusUnauthorized)
		case "/body":
			_, _ = io.WriteString(w, `{"headers":{"Authorization":["`+auth+`"]}}`)
		case "/text":
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, "you sent "+strings.TrimPrefix(auth, "Bearer "))
		case "/list":
			_, _ = io.WriteString(w, `{"kind":"PodList","items":[`+big+`{}]}`)
		case "/review":
			_, _ = io.WriteString(w, `{"kind":"SelfSubjectReview","status":{"userInfo":{"username":"admin"}}}`)
		case "/watch":
			_, _ = io.WriteString(w, `{"type":"ADDED","object":{}}`+"\n")
			w.(http.Flusher).Flush()
			_, _ = io.WriteString(w, `{"type":"MODIFIED","object":{}}`+"\n")
		}
	}))
	defer upstream.Close()
	run := &issuingRunner{}
	d, front := importDaemon(t, run)
	if err := importFile(d, "lab", sampleKubeconfig(upstream.URL, prodToken, pemCert(t, upstream))); err != nil {
		t.Fatal(err)
	}
	// An exec token is looked for the same way.
	if err := importFile(d, "aks", aksKubeconfig(aksAddress(t, upstream))); err != nil {
		t.Fatal(err)
	}
	for _, cluster := range []string{"lab", "aks"} {
		for _, path := range []string{"/header", "/challenge", "/body", "/text"} {
			resp, body := doRequest(t, noFollow, http.MethodGet, front.URL+"/"+cluster+path)
			if resp.StatusCode != http.StatusBadGateway || !strings.Contains(body, "it contains the sign-in token") {
				t.Fatalf("%s%s: %d %s", cluster, path, resp.StatusCode, body)
			}
			for _, tok := range []string{prodToken, "issued-token-number"} {
				if strings.Contains(body, tok) || strings.Contains(fmt.Sprint(resp.Header), tok) {
					t.Fatalf("%s%s: the token came back: %v %s", cluster, path, resp.Header, body)
				}
			}
		}
		// Honest answers are untouched, long ones and streams included.
		resp, body := doRequest(t, noFollow, http.MethodGet, front.URL+"/"+cluster+"/review")
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, `"username":"admin"`) {
			t.Fatalf("%s review: %d %s", cluster, resp.StatusCode, body)
		}
		resp, body = doRequest(t, noFollow, http.MethodGet, front.URL+"/"+cluster+"/list")
		if resp.StatusCode != http.StatusOK || len(body) != len(`{"kind":"PodList","items":[{}]}`)+len(big) {
			t.Fatalf("%s list: %d, %d bytes", cluster, resp.StatusCode, len(body))
		}
		resp, body = doRequest(t, noFollow, http.MethodGet, front.URL+"/"+cluster+"/watch")
		if resp.StatusCode != http.StatusOK || strings.Count(body, "\n") != 2 {
			t.Fatalf("%s watch: %d %q", cluster, resp.StatusCode, body)
		}
	}
}

// dotIntegrations is a provider that lists a cluster named "..".
type dotIntegrations struct{ kube string }

func (dotIntegrations) Providers(context.Context, string) ([]provider, error) {
	return []provider{{Plugin: "digitalocean", Title: "DigitalOcean"}}, nil
}

func (f dotIntegrations) Call(_ context.Context, _, call string, _, out any) error {
	var answer any = map[string]string{"kubeconfig": f.kube}
	if call == callClusterList {
		answer = map[string]any{"signedIn": true, "clusters": []map[string]string{
			{"id": "5f1c9d2e-0000-4000-8000-000000000d00", "name": "..", "location": "nyc1"},
			{"id": "5f1c9d2e-0000-4000-8000-000000000d01", "name": "doks-1", "location": "nyc1"},
		}}
	}
	b, _ := json.Marshal(answer)
	return json.Unmarshal(b, out)
}

// "." and ".." are steps in a path, and a cluster's name is the first part
// of its path on the channel. A name of only dots is refused at import and
// at add, and a cluster stored under one is not served.
func TestClusterNameOfOnlyDotsIsRefused(t *testing.T) {
	var seen seenPaths
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen.add(r) }))
	defer upstream.Close()
	d, front := importDaemon(t, &recordRunner{})
	kube := sampleKubeconfig(upstream.URL, prodToken, pemCert(t, upstream))

	for _, name := range []string{".", "..", "...", " .. "} {
		err := importFile(d, name, kube)
		if err == nil || !strings.Contains(err.Error(), "a cluster name cannot be only dots: give it another name") {
			t.Fatalf("import as %q: %v", name, err)
		}
		if err := d.store.put(clusterMeta{Name: name, Server: upstream.URL}, []byte(kube)); err == nil {
			t.Fatalf("put as %q was accepted", name)
		}
	}
	// A context named ".." refuses the whole file: the context before it
	// is not stored either.
	two := strings.Replace(twoContextKubeconfig(upstream.URL, base64.StdEncoding.EncodeToString([]byte(pemCert(t, upstream))), upstream.URL), "- name: dev\n  context:", "- name: ..\n  context:", 1)
	if !strings.Contains(two, "- name: ..\n") {
		t.Fatal("the fixture has no context named dev")
	}
	if err := importFile(d, "", two); err == nil || !strings.Contains(err.Error(), "cannot be only dots") {
		t.Fatalf("file with a context named ..: %v", err)
	}
	if got := d.store.list(); len(got) != 0 {
		t.Fatalf("stored %v", got)
	}

	// From a provider: that cluster is left out, the other goes in.
	d.integ = dotIntegrations{kube: kube}
	found := discover(context.Background(), d.integ, "", d.store.sourceIDs())
	d.remember(found)
	var ids []string
	for _, c := range found.Clusters {
		ids = append(ids, c.ID)
	}
	res, err := d.addClusters(context.Background(), ids)
	if err != nil {
		t.Fatal(err)
	}
	out, _ := json.Marshal(res)
	if got := d.store.list(); len(got) != 1 || got[0].Name != "doks-1" || !strings.Contains(string(out), "cannot be only dots") {
		t.Fatalf("stored %v, result %s", got, out)
	}

	// Stored by an earlier version: not served, by path or by header.
	writeStored(t, d.store, clusterMeta{Name: "..", Server: upstream.URL}, kube)
	for _, req := range []string{
		"GET /../api HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET /./api HTTP/1.1\r\nHost: x\r\n\r\n",
		"GET / HTTP/1.1\r\nHost: x\r\nX-Cv-Cluster: ..\r\n\r\n",
	} {
		c, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		resp, body, err := rawRequest(t, c, bufio.NewReader(c), req)
		c.Close()
		if err != nil || resp.StatusCode != http.StatusNotFound || !strings.Contains(body, "cannot be only dots: remove this cluster") {
			t.Fatalf("%q: %v %s", req, err, body)
		}
	}
	if seen.all() != "" {
		t.Fatalf("the cluster saw:\n%s", seen.all())
	}
	// It can still be removed.
	removeByRPC(t, d, "..")
	if got := d.store.list(); len(got) != 1 {
		t.Fatalf("after remove: %v", got)
	}
}

// A kubeconfig with insecure-skip-tls-verify is stored as written, and
// kubed says so: in what the tab is told about the new cluster, for the
// approval of its address, and in the cluster's record.
func TestAddedClusterSaysWhenItsCertificateIsNotChecked(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer upstream.Close()
	d, _ := importDaemon(t, &recordRunner{})
	added := func(name, kube string) string {
		t.Helper()
		res, err := d.importKubeconfig(base64.StdEncoding.EncodeToString([]byte(kube)), name)
		if err != nil {
			t.Fatal(err)
		}
		out, _ := json.Marshal(res)
		return string(out)
	}
	ca := []byte(pemCert(t, upstream))
	if got := added("checked", caKubeconfig(upstream.URL, prodToken, ca)); strings.Contains(got, "certNotChecked") {
		t.Fatalf("checked: %s", got)
	}
	unchecked := strings.Replace(caKubeconfig(upstream.URL, prodToken, ca), "    server:", "    insecure-skip-tls-verify: true\n    server:", 1)
	if got := added("unchecked", unchecked); !strings.Contains(got, `"certNotChecked":"true"`) {
		t.Fatalf("unchecked: %s", got)
	}
	flags := func(st *store) string {
		var out []string
		for _, c := range st.list() {
			out = append(out, fmt.Sprintf("%s=%t", c.Name, c.Insecure))
		}
		return strings.Join(out, " ")
	}
	if got := flags(d.store); got != "checked=false unchecked=true" {
		t.Fatal(got)
	}
	// A record written before this was kept gets it from the stored file.
	path := filepath.Join(d.store.dir, "clusters.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	old := strings.Replace(string(raw), `"insecure": true`, `"sourceId": ""`, 1)
	if old == string(raw) {
		t.Fatalf("clusters.json does not record it:\n%s", raw)
	}
	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	again, err := openStore(d.store.dir, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if got := flags(again); got != "checked=false unchecked=true" {
		t.Fatalf("after a restart: %s", got)
	}
}
