//go:build fakes

package internet

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

func start(t *testing.T) *Internet {
	t.Helper()
	return startCfg(t, Config{})
}

func startCfg(t *testing.T, cfg Config) *Internet {
	t.Helper()
	n, err := Start(cfg)
	if err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = n.Close() })
	return n
}

func doReq(t *testing.T, c *http.Client, method, rawURL, token, body string, hdr map[string]string) (int, http.Header, []byte) {
	t.Helper()
	var rdr io.Reader
	if body != "" {
		rdr = strings.NewReader(body)
	}
	req, err := http.NewRequest(method, rawURL, rdr)
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, rawURL, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	return resp.StatusCode, resp.Header, b
}

func TestDialAndTLS(t *testing.T) {
	t.Parallel()
	n := start(t)
	ctx := context.Background()

	for _, host := range Hosts() {
		t.Run(host, func(t *testing.T) {
			conn, err := n.DialContext(ctx, "tcp", host+":443")
			if err != nil {
				t.Fatalf("dial: %v", err)
			}
			defer conn.Close()
			tlsConn := tls.Client(conn, &tls.Config{
				ServerName: host,
				RootCAs:    n.CertPool(),
				MinVersion: tls.VersionTLS12,
			})
			if err := tlsConn.HandshakeContext(ctx); err != nil {
				t.Fatalf("handshake: %v", err)
			}
			defer tlsConn.Close()
			certs := tlsConn.ConnectionState().PeerCertificates
			if len(certs) == 0 {
				t.Fatal("no peer certificate")
			}
			if err := certs[0].VerifyHostname(host); err != nil {
				t.Fatalf("certificate is not for %s: %v", host, err)
			}
		})
	}

	c := n.Client()
	code, _, _ := doReq(t, c, http.MethodGet, "https://GitHub.com/", "", "", nil)
	if code >= 500 {
		t.Fatalf("mixed-case host status %d", code)
	}
	req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
	if err != nil {
		t.Fatal(err)
	}
	if proxyURL, err := n.Transport().Proxy(req); err != nil || proxyURL != nil {
		t.Fatalf("transport proxy = %v, %v", proxyURL, err)
	}
	conn, err := n.DialContext(ctx, "tcp", "github.com.:443")
	if err != nil {
		t.Fatalf("trailing dot: %v", err)
	}
	conn.Close()
}

func TestDialRejectsUnknown(t *testing.T) {
	t.Parallel()
	n := start(t)
	ctx := context.Background()
	tests := []struct {
		name    string
		network string
		addr    string
		unknown bool
	}{
		{"other port", "tcp", "github.com:80", true},
		{"unknown name", "tcp", "evil.example:443", true},
		{"missing port", "tcp", "github.com", false},
		{"udp", "udp", "github.com:443", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := n.DialContext(ctx, tt.network, tt.addr)
			if err == nil {
				t.Fatal("dial succeeded")
			}
			if errors.Is(err, ErrUnknownHost) != tt.unknown {
				t.Fatalf("errors.Is(err, ErrUnknownHost) = %v, err = %v", errors.Is(err, ErrUnknownHost), err)
			}
		})
	}
	if _, err := n.DialContext(nil, "tcp", "github.com:443"); err == nil {
		t.Fatal("nil context dial succeeded")
	}

	c := n.Client()
	req, err := http.NewRequest(http.MethodGet, "https://evil.example/", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.Do(req)
	if !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("client dial: %v", err)
	}
}

func TestNilInternetDoesNotDial(t *testing.T) {
	var n *Internet
	_, err := n.DialContext(context.Background(), "tcp", "github.com:443")
	if !errors.Is(err, ErrUnknownHost) {
		t.Fatalf("dial: %v", err)
	}
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if n.CertPool() != nil || n.CACertPEM() != nil {
		t.Fatal("nil Internet returned certificates")
	}
	resp, err := n.Client().Get("https://example.com/")
	if err == nil {
		resp.Body.Close()
		t.Fatal("nil client reached a server")
	}
	checks := []error{
		n.SetRejectTokens(ServiceGitHub, true),
		n.SetDelay(ServiceGitHub, time.Millisecond),
		n.SetCloseMidStream(ServiceAKS, true),
		n.ApproveGitHub(),
		n.ApproveEntra(),
	}
	for _, err := range checks {
		if err == nil {
			t.Fatal("nil Internet accepted a switch")
		}
	}
}

func TestSwitchErrors(t *testing.T) {
	t.Parallel()
	n := start(t)
	tests := []struct {
		name string
		err  error
	}{
		{"unknown reject", n.SetRejectTokens("nope", true)},
		{"unknown delay", n.SetDelay("nope", time.Millisecond)},
		{"unknown cut", n.SetCloseMidStream("", true)},
		{"negative delay", n.SetDelay(ServiceGitHub, -time.Millisecond)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.err == nil {
				t.Fatal("expected an error")
			}
		})
	}
	if err := n.SetDelay(ServiceGitHub, 0); err != nil {
		t.Fatal(err)
	}
}

func TestCloseStopsDial(t *testing.T) {
	t.Parallel()
	n := start(t)
	if err := n.Close(); err != nil {
		t.Fatal(err)
	}
	if err := n.Close(); err != nil {
		t.Fatal("second close")
	}
	_, err := n.DialContext(context.Background(), "tcp", "github.com:443")
	if err == nil {
		t.Fatal("dial after close succeeded")
	}
}

func TestDelayAndCancel(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	warm, _, _ := doReq(t, c, http.MethodGet, "https://api.github.com/user", DefaultGitHubToken, "", nil)
	if warm != http.StatusOK {
		t.Fatalf("warm-up status %d", warm)
	}

	const delay = 50 * time.Millisecond
	if err := n.SetDelay(ServiceGitHub, delay); err != nil {
		t.Fatal(err)
	}
	startAt := time.Now()
	code, _, _ := doReq(t, c, http.MethodGet, "https://api.github.com/user", DefaultGitHubToken, "", nil)
	elapsed := time.Since(startAt)
	if code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
	if elapsed < delay {
		t.Fatalf("response took %s, want at least %s", elapsed, delay)
	}
	// A different service is not held for GitHub's delay.
	if err := n.SetDelay(ServiceGitHub, 0); err != nil {
		t.Fatal(err)
	}

	if err := n.SetDelay(ServiceARM, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	c.Timeout = 80 * time.Millisecond
	startAt = time.Now()
	req, err := http.NewRequest(http.MethodGet, "https://management.azure.com/subscriptions", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+DefaultEntraToken)
	_, err = c.Do(req)
	elapsed = time.Since(startAt)
	if err == nil {
		t.Fatal("expected the delay to be cancelled by the client timeout")
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("handler kept the request for %s", elapsed)
	}
}

func TestConcurrentSwitches(t *testing.T) {
	t.Parallel()
	n := start(t)
	c := n.Client()
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 30; i++ {
			_ = n.SetRejectTokens(ServiceGitHub, i%2 == 0)
			_ = n.SetDelay(ServiceGitHub, time.Duration(i%3)*time.Millisecond)
			_ = n.SetCloseMidStream(ServiceAll, i%2 == 0)
			_ = n.ApproveGitHub()
			_ = n.ApproveEntra()
		}
	}()
	for i := 0; i < 30; i++ {
		req, err := http.NewRequest(http.MethodGet, "https://api.github.com/user", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+DefaultGitHubToken)
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	<-done
}
