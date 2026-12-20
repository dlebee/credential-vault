package main

import (
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

// Real GitHub offers HTTP/2. The upstream transport speaks HTTP/1.1, so it
// must not offer h2 in the TLS handshake, or the server picks h2 and hangs
// up on the HTTP/1.1 request (git saw "cannot reach github.com: EOF").
func TestUpstreamAgainstHTTP2Server(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", ca)
	t.Setenv("HTTPS_PROXY", "")

	// The shape of the bug: HTTP/1.1 forced but h2 still offered.
	naive := upstreamTransport().(*http.Transport).Clone()
	naive.TLSClientConfig.NextProtos = []string{"h2", "http/1.1"}
	if resp, err := (&http.Client{Transport: naive}).Get(srv.URL); err == nil {
		resp.Body.Close()
		t.Skip("this Go version copes with the mismatch; nothing to prove")
	}

	resp, err := (&http.Client{Transport: upstreamTransport()}).Get(srv.URL)
	if err != nil {
		t.Fatalf("upstream against an h2 server: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || resp.ProtoMajor != 1 {
		t.Fatalf("got %d %s", resp.StatusCode, resp.Proto)
	}
}
