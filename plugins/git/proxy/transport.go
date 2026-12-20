package main

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/url"
	"os"
	"time"
)

func upstreamClient() *http.Client {
	return &http.Client{
		Timeout:   60 * time.Second,
		Transport: upstreamTransport(),
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// upstreamTransport honors HTTPS_PROXY and SSL_CERT_FILE. macOS Go does not
// read SSL_CERT_FILE, and the tests point it at a fake CA.
func upstreamTransport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = proxyFromEnv
	// HTTP/1.1 only, and say so in the TLS handshake. A clone of the
	// default transport can still offer h2 by ALPN: GitHub then picks
	// HTTP/2, this transport speaks HTTP/1.1, and GitHub hangs up (EOF).
	tr.ForceAttemptHTTP2 = false
	tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}}
	path := os.Getenv("SSL_CERT_FILE")
	if path == "" {
		return tr
	}
	pem, err := os.ReadFile(path)
	if err != nil {
		return tr
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if pool.AppendCertsFromPEM(pem) {
		tr.TLSClientConfig.RootCAs = pool
	}
	return tr
}

func proxyFromEnv(req *http.Request) (*url.URL, error) {
	raw := os.Getenv("HTTPS_PROXY")
	if raw == "" {
		raw = os.Getenv("https_proxy")
	}
	if raw == "" {
		raw = os.Getenv("HTTP_PROXY")
	}
	if raw == "" {
		raw = os.Getenv("http_proxy")
	}
	if raw == "" {
		return nil, nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	return u, nil
}
