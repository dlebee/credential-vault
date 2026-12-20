//go:build fakes

package egress

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/internet"
)

func TestHTTPSGetThroughProxy(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "api.github.com:443")
	if err := h.proxy.SetOptions("prod", "api.github.com:443", Options{}); err != nil {
		t.Fatal(err)
	}
	inet := startInternet(t)
	h.useInternet(inet)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := startUnixProxy(t, h, ctx)
	client := proxyClient(t, srv.ln.Addr().String(), inet)
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+internet.DefaultGitHubToken)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d body %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), internet.GitHubLogin) {
		t.Fatalf("body %s", body)
	}
	client.CloseIdleConnections()
	cancel()
	srv.shutdown()

	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Rules) != 1 || snap.Rules[0].Rule != "api.github.com:443" {
		t.Fatalf("snapshot %+v", snap.Rules)
	}
	if snap.Rules[0].BytesIn == 0 || snap.Rules[0].BytesOut == 0 {
		t.Fatalf("bytes %+v", snap.Rules[0])
	}
	for _, rec := range snap.Rules[0].Records {
		if rec.Result == ResultOpen {
			t.Fatalf("tunnel still open: %+v", rec)
		}
	}
	if h.resolver.calls.Load() < 1 {
		t.Fatal("name was not resolved")
	}
	if got := h.lastDial(); got != "1.2.3.4:443" {
		t.Fatalf("dialed %q", got)
	}
}

func TestSlowAndMidstreamFake(t *testing.T) {
	t.Parallel()
	h := newHarness(t)
	h.install(t, "git", "proxy", "api.github.com:443", internet.AKSHost+":443")
	if err := h.proxy.SetOptions("prod", "api.github.com:443", Options{}); err != nil {
		t.Fatal(err)
	}
	if err := h.proxy.SetOptions("prod", internet.AKSHost+":443", Options{}); err != nil {
		t.Fatal(err)
	}
	h.resolver.set(internet.AKSHost, "1.2.3.4")
	inet := startInternet(t)
	if err := inet.SetDelay(internet.ServiceGitHub, 50*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	if err := inet.SetCloseMidStream(internet.ServiceAKS, true); err != nil {
		t.Fatal(err)
	}
	h.useInternet(inet)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv := startUnixProxy(t, h, ctx)
	client := proxyClient(t, srv.ln.Addr().String(), inet)

	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+internet.DefaultGitHubToken)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("slow status %d", resp.StatusCode)
	}
	if time.Since(start) < 50*time.Millisecond {
		t.Fatalf("slow upstream returned in %s", time.Since(start))
	}

	watch, err := http.NewRequest(http.MethodGet, "https://"+internet.AKSHost+"/api/v1/namespaces/default/pods?watch=true", nil)
	if err != nil {
		t.Fatal(err)
	}
	watch.Header.Set("Authorization", "Bearer "+internet.DefaultAKSToken)
	wresp, err := client.Do(watch)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(wresp.Body)
	wresp.Body.Close()
	// The fake closes the watch after the first event, so the chunked
	// body can end without its terminator.
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "ADDED") {
		t.Fatalf("watch body %s", got)
	}
	client.CloseIdleConnections()
	cancel()
	srv.shutdown()
	snap, err := h.proxy.Snapshot("prod", time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	var bytes int64
	for _, st := range snap.Rules {
		bytes += st.BytesIn
		for _, rec := range st.Records {
			if rec.Result == ResultOpen {
				t.Fatalf("tunnel still open: %+v", rec)
			}
		}
	}
	if bytes == 0 {
		t.Fatalf("no bytes counted: %+v", snap.Rules)
	}
}

func startInternet(t *testing.T) *internet.Internet {
	t.Helper()
	inet, err := internet.Start(internet.Config{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	return inet
}

func (h *harness) useInternet(inet *internet.Internet) {
	h.proxy.dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
		h.dials.Add(1)
		h.dialMu.Lock()
		h.dialAddr = addr
		h.dialMu.Unlock()
		host, ok := DialHost(ctx)
		if !ok {
			return nil, errors.New("dial context has no host")
		}
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		return inet.DialContext(ctx, network, net.JoinHostPort(host, port))
	}
}

type unixProxy struct {
	ln     net.Listener
	wg     sync.WaitGroup
	accept chan struct{}
	once   sync.Once
}

func startUnixProxy(t *testing.T, h *harness, ctx context.Context) *unixProxy {
	t.Helper()
	ln, err := net.Listen("unix", t.TempDir()+"/s")
	if err != nil {
		t.Fatal(err)
	}
	s := &unixProxy{ln: ln, accept: make(chan struct{})}
	go func() {
		defer close(s.accept)
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() {
				defer s.wg.Done()
				_ = h.proxy.Serve(ctx, c, h.id)
			}()
		}
	}()
	t.Cleanup(s.shutdown)
	return s
}

func (s *unixProxy) shutdown() {
	s.once.Do(func() {
		_ = s.ln.Close()
		<-s.accept
		s.wg.Wait()
	})
}

func proxyClient(t *testing.T, sock string, inet *internet.Internet) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(&url.URL{Scheme: "http", Host: "vault-proxy"}),
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return net.Dial("unix", sock)
			},
			TLSClientConfig: &tls.Config{RootCAs: inet.CertPool()},
		},
	}
}
