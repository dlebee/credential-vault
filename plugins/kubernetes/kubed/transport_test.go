package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// One upstream transport per cluster, reused across requests and speaking
// HTTP/2, so many requests and watches share one connection out of the
// vault. New TLS settings make a new transport.
func TestUpstreamTransportReusedOverHTTP2(t *testing.T) {
	var conns atomic.Int32
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor != 2 {
			http.Error(w, "want HTTP/2", http.StatusHTTPVersionNotSupported)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	upstream.EnableHTTP2 = true
	upstream.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	upstream.StartTLS()
	defer upstream.Close()

	p := &proxy{}
	creds := kubeFile{Server: upstream.URL, CAData: []byte(pemCert(t, upstream))}
	transport := func(cluster string, creds kubeFile) http.RoundTripper {
		t.Helper()
		rt, err := p.transport(cluster, creds)
		if err != nil {
			t.Fatal(err)
		}
		return rt
	}
	tr := transport("lab", creds)
	if transport("lab", creds) != tr {
		t.Fatal("a second request made a new transport")
	}
	for i := 0; i < 5; i++ {
		req, _ := http.NewRequest(http.MethodGet, upstream.URL+"/version", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
			t.Fatalf("got %s %d", resp.Proto, resp.StatusCode)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("%d upstream connections for 5 requests, want 1", n)
	}
	creds.Insecure = true
	if transport("lab", creds) == tr {
		t.Fatal("changed TLS settings kept the old transport")
	}
	if transport("other", creds) == transport("lab", creds) {
		t.Fatal("two clusters share a transport")
	}
}
