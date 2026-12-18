package main

// Kubernetes on the Mac side. While the engine runs, each kube-context vault
// gets a local HTTPS listener on 127.0.0.1 (a stable port per vault). The stand-in
// kubeconfig ~/.cv/kube/config (0600) has one context per context inside the
// vault, named cv/<vault>/<context>, with no cluster credential: only a
// random per-vault access token, so other programs can't use the port just
// by finding it. Requests go over vsock to the vault's proxy, which adds the
// real credentials. Locked vaults answer with a clear kubectl error.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

func kubeDir() string { return filepath.Join(vault.Home(), "kube") }

// KubeconfigPath is the stand-in kubeconfig the app offers to kubectl.
func KubeconfigPath() string { return filepath.Join(kubeDir(), "config") }

func kubeToken(name string) (string, error) {
	p := filepath.Join(vault.Home(), "vaults", name, "kube.token")
	if b, err := os.ReadFile(p); err == nil && len(b) >= 32 {
		return strings.TrimSpace(string(b)), nil
	}
	b := make([]byte, 24)
	rand.Read(b)
	t := "cv_" + hex.EncodeToString(b)
	return t, os.WriteFile(p, []byte(t), 0o600)
}

func kubePort(name string) int {
	h := fnv.New32a()
	h.Write([]byte(name))
	return 41000 + int(h.Sum32()%900)
}

type kubeServer struct {
	e     *engine
	name  string
	token string
	port  int
	ca    []byte
	srv   *http.Server
}

// localTLS returns this Mac's certificate for 127.0.0.1, made once and kept
// in ~/.cv/kube (0600). kubectl only sends tokens over HTTPS, even locally.
func localTLS() (tls.Certificate, []byte, error) {
	crtPath, keyPath := filepath.Join(kubeDir(), "local.crt"), filepath.Join(kubeDir(), "local.key")
	if c, err := tls.LoadX509KeyPair(crtPath, keyPath); err == nil {
		pemBytes, _ := os.ReadFile(crtPath)
		return c, pemBytes, nil
	}
	if err := os.MkdirAll(kubeDir(), 0o700); err != nil {
		return tls.Certificate{}, nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	serial, _ := rand.Int(rand.Reader, big.NewInt(1<<62))
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "credential-vault local"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(10, 0, 0),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	kb, _ := x509.MarshalECPrivateKey(key)
	crtPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600); err != nil {
		return tls.Certificate{}, nil, err
	}
	if err := os.WriteFile(crtPath, crtPEM, 0o600); err != nil {
		return tls.Certificate{}, nil, err
	}
	c, err := tls.LoadX509KeyPair(crtPath, keyPath)
	return c, crtPEM, err
}

// startKube opens the local listener for vault name, if not already open.
func (e *engine) startKube(name string) (*kubeServer, error) {
	if ks, ok := e.kube[name]; ok {
		return ks, nil
	}
	tok, err := kubeToken(name)
	if err != nil {
		return nil, err
	}
	cert, caPEM, err := localTLS()
	if err != nil {
		return nil, err
	}
	var ln net.Listener
	port := kubePort(name)
	for i := 0; i < 50; i++ {
		if ln, err = net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port+i)); err == nil {
			port += i
			break
		}
	}
	if err != nil {
		return nil, err
	}
	ks := &kubeServer{e: e, name: name, token: tok, port: port, ca: caPEM}
	ks.srv = &http.Server{Handler: ks, ReadHeaderTimeout: 30 * time.Second,
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){}} // HTTP/1.1 only: upgrades
	go ks.srv.Serve(tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}))
	e.kube[name] = ks
	return ks, nil
}

func (ks *kubeServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// The token is "<vault token>.<context, base64url>": one per context, so
	// routing works whatever path kubectl sends (get --raw drops path prefixes).
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	base, encCtx, _ := strings.Cut(got, ".")
	ctxBytes, derr := base64.RawURLEncoding.DecodeString(encCtx)
	if subtle.ConstantTimeCompare([]byte(base), []byte(ks.token)) != 1 || derr != nil || len(ctxBytes) == 0 {
		kubeStatus(w, http.StatusUnauthorized, "credential-vault: missing or wrong access token for vault "+ks.name)
		return
	}
	ctx := string(ctxBytes)
	r.URL.Path = "/clusters/" + ctx + r.URL.Path
	r.URL.RawPath = ""
	ks.e.mu.Lock()
	v, ok := ks.e.vms[ks.name]
	ks.e.mu.Unlock()
	if !ok {
		kubeStatus(w, http.StatusServiceUnavailable, "credential-vault: vault "+ks.name+" is locked. Unlock it in the credential-vault app, then try again.")
		return
	}
	release, ok := v.Acquire()
	if !ok {
		kubeStatus(w, http.StatusTooManyRequests, "credential-vault: too many connections to vault "+ks.name+" at once")
		return
	}
	defer release()
	conn, err := v.Kube()
	if err != nil {
		kubeStatus(w, http.StatusBadGateway, "credential-vault: "+err.Error())
		return
	}
	defer conn.Close()
	r.Header.Del("Authorization") // the vault never sees the local token
	record(ks.e.log, "vault.kube", ks.name, nil, map[string]string{"context": ctx, "request": r.Method + " " + strings.TrimPrefix(r.URL.Path, "/clusters/"+ctx)})

	// Hijack and splice: one request per vsock connection keeps upgrades
	// (exec, port-forward) and streams (watch, logs -f) intact.
	hj, ok := w.(http.Hijacker)
	if !ok {
		kubeStatus(w, http.StatusInternalServerError, "credential-vault: cannot stream")
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	r.Header.Set("Connection", strings.TrimSpace(r.Header.Get("Connection")))
	if r.Header.Get("Upgrade") == "" {
		r.Header.Set("Connection", "close")
	}
	if err := r.Write(conn); err != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		if n := buf.Reader.Buffered(); n > 0 {
			b, _ := buf.Reader.Peek(n)
			conn.Write(b)
		}
		io.Copy(conn, client)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			cw.CloseWrite()
		}
		close(done)
	}()
	io.Copy(client, bufio.NewReader(conn))
	if cw, ok := client.(interface{ CloseWrite() error }); ok {
		cw.CloseWrite()
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}
}

func kubeStatus(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, `{"kind":"Status","apiVersion":"v1","status":"Failure","message":%q,"code":%d}`, msg, code)
}

// writeKubeconfig writes the stand-in kubeconfig for every kube vault:
// contexts maps vault name to the context names inside it.
// VaultKubeconfigPath is one vault's own kubeconfig: only its clusters.
func VaultKubeconfigPath(vault string) string { return filepath.Join(kubeDir(), vault+".kubeconfig") }

// writeKubeconfig writes the shared file with every vault's clusters, and
// one file per vault with only its own, and removes files of vaults gone.
func writeKubeconfig(servers map[string]*kubeServer, contexts map[string][]string) error {
	if err := os.MkdirAll(kubeDir(), 0o700); err != nil {
		return err
	}
	var vaults []string
	for v := range servers {
		vaults = append(vaults, v)
	}
	sort.Strings(vaults)
	if err := writeFileAtomic(KubeconfigPath(), kubeconfigText(vaults, servers, contexts)); err != nil {
		return err
	}
	keep := map[string]bool{}
	for _, v := range vaults {
		keep[VaultKubeconfigPath(v)] = true
		if err := writeFileAtomic(VaultKubeconfigPath(v), kubeconfigText([]string{v}, servers, contexts)); err != nil {
			return err
		}
	}
	old, _ := filepath.Glob(filepath.Join(kubeDir(), "*.kubeconfig"))
	for _, f := range old {
		if !keep[f] {
			os.Remove(f)
		}
	}
	return nil
}

func kubeconfigText(vaults []string, servers map[string]*kubeServer, contexts map[string][]string) string {
	var b strings.Builder
	b.WriteString("# Written by credential-vault. Holds no cluster credentials: only local\n# access tokens for the vaults. Real credentials stay inside each vault.\napiVersion: v1\nkind: Config\n")
	if len(vaults) == 1 && len(contexts[vaults[0]]) > 0 {
		fmt.Fprintf(&b, "current-context: cv/%s/%s\n", vaults[0], contexts[vaults[0]][0])
	}
	b.WriteString("clusters:\n")
	for _, v := range vaults {
		for _, c := range contexts[v] {
			fmt.Fprintf(&b, "- name: cv/%s/%s\n  cluster:\n    server: https://127.0.0.1:%d\n    certificate-authority-data: %s\n", v, c, servers[v].port, base64.StdEncoding.EncodeToString(servers[v].ca))
		}
	}
	b.WriteString("users:\n")
	for _, v := range vaults {
		for _, c := range contexts[v] {
			fmt.Fprintf(&b, "- name: cv/%s/%s\n  user:\n    token: %s.%s\n", v, c, servers[v].token, base64.RawURLEncoding.EncodeToString([]byte(c)))
		}
	}
	b.WriteString("contexts:\n")
	for _, v := range vaults {
		for _, c := range contexts[v] {
			fmt.Fprintf(&b, "- name: cv/%s/%s\n  context:\n    cluster: cv/%s/%s\n    user: cv/%s/%s\n", v, c, v, c, v, c)
		}
	}
	return b.String()
}

func writeFileAtomic(p, s string) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(s), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// Cluster (context) names per vault, kept so the Mac's kubeconfig files
// still list a vault's clusters after a restart or while it's locked.
// Names only: no credentials.
func contextsPath(vault string) string { return filepath.Join(kubeDir(), vault+".contexts.json") }

func saveContexts(vault string, ctxs []string) {
	os.MkdirAll(kubeDir(), 0o700)
	b, _ := json.Marshal(ctxs)
	writeFileAtomic(contextsPath(vault), string(b))
}

func loadAllContexts() map[string][]string {
	m := map[string][]string{}
	fs, _ := filepath.Glob(filepath.Join(kubeDir(), "*.contexts.json"))
	for _, f := range fs {
		var c []string
		if b, err := os.ReadFile(f); err == nil && json.Unmarshal(b, &c) == nil {
			m[strings.TrimSuffix(filepath.Base(f), ".contexts.json")] = c
		}
	}
	return m
}

func providersOrNil(name string) []string {
	p, _ := providersOf(name)
	return p
}
