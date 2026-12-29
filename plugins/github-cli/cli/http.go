package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"
)

func githubClient(cfg config) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cfg.SSLCertFile != "" {
		if pool, err := certPool(cfg.SSLCertFile); err == nil {
			tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
		}
	}
	return &http.Client{Timeout: 30 * time.Second, Transport: tr}
}

func certPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("SSL_CERT_FILE: %w", err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("SSL_CERT_FILE %s: no certificates", path)
	}
	return pool, nil
}

// maxEchoBody is the largest answer that is read whole before any of it
// is passed on, so that a refusal can be a plain answer.
const maxEchoBody = 64 << 10

// echoError is why an answer was not passed on.
type echoError string

func (e echoError) Error() string { return string(e) }

const (
	errEcho       echoError = "contains the vault's token"
	errEchoUnread echoError = "is compressed in a way the vault cannot read"
)

// echoTokens are the tokens the proxy added to one request.
type echoTokens [][]byte

func newEchoTokens(tokens ...string) echoTokens {
	var out echoTokens
	for _, t := range tokens {
		if t != "" {
			out = append(out, []byte(t))
		}
	}
	return out
}

func (t echoTokens) in(b []byte) bool {
	return slices.ContainsFunc(t, func(tok []byte) bool { return bytes.Contains(b, tok) })
}

func (t echoTokens) inHeader(h http.Header) bool {
	for _, values := range h {
		for _, v := range values {
			if t.in([]byte(v)) {
				return true
			}
		}
	}
	return false
}

// tokenByte reports whether c is a character bearer tokens are made of
// (RFC 6750, b64token).
func tokenByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.IndexByte("-._~+/=", c) >= 0
}

// headerByte reports whether c can be in a header, as every token is.
func headerByte(c byte) bool { return c == '\t' || c >= ' ' && c != 0x7f }

// waits is how many bytes at the end of b wait for the next ones: the
// characters there that a token could be made of, up to one less than the
// longest token. With a token that has any other character, all count that
// can be in a header, so a line still goes on at its end.
func (t echoTokens) waits(b []byte) int {
	longest, usual := 0, true
	for _, tok := range t {
		longest = max(longest, len(tok))
		usual = usual && !slices.ContainsFunc(tok, func(c byte) bool { return !tokenByte(c) })
	}
	most, n := min(longest-1, len(b)), 0
	for n < most && (tokenByte(b[len(b)-1-n]) || !usual && headerByte(b[len(b)-1-n])) {
		n++
	}
	return n
}

// checkEcho keeps an answer that holds a token the proxy added to its
// request from being passed on. Every header is read. A small answer of
// text is read whole first, so the refusal is a plain answer. Any other
// body is searched as it passes (echoScan), and a trailer that holds a
// token is dropped. An upgraded connection is not read.
func checkEcho(resp *http.Response, tokens echoTokens) error {
	if len(tokens) == 0 {
		return nil
	}
	if tokens.inHeader(resp.Header) {
		return errEcho
	}
	if resp.StatusCode == http.StatusSwitchingProtocols || (resp.Request != nil && resp.Request.Method == http.MethodHead) {
		return nil
	}
	trailers := func() {
		for name, values := range resp.Trailer {
			if tokens.inHeader(http.Header{name: values}) {
				delete(resp.Trailer, name)
			}
		}
	}
	if resp.ContentLength <= 0 || resp.ContentLength > maxEchoBody || !echoText(resp.Header) {
		resp.Body = &echoScan{src: resp.Body, tokens: tokens, atEnd: trailers}
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxEchoBody+1))
	if err != nil {
		return err
	}
	text := b
	if enc := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))); enc != "" && enc != "identity" && len(b) > 0 {
		// The proxy asks for no encoding it cannot undo, so this is rare:
		// a file that is stored compressed.
		if text, err = gunzipSmall(enc, b); err != nil {
			return errEchoUnread
		}
	}
	if tokens.in(text) {
		return errEcho
	}
	_ = resp.Body.Close()
	trailers()
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return nil
}

// echoText reports whether an answer's body is text: JSON, XML, text, or
// of no stated type.
func echoText(h http.Header) bool {
	kind, _, _ := mime.ParseMediaType(h.Get("Content-Type"))
	return kind == "" || strings.HasPrefix(kind, "text/") || strings.HasSuffix(kind, "json") || strings.HasSuffix(kind, "xml") || kind == "message/http"
}

// gunzipSmall undoes gzip on a small body, up to a bound.
func gunzipSmall(enc string, b []byte) ([]byte, error) {
	const most = 4 << 20
	if enc != "gzip" && enc != "x-gzip" {
		return nil, errEchoUnread
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	out, err := io.ReadAll(io.LimitReader(zr, most+1))
	if err == nil && len(out) > most {
		err = errEchoUnread
	}
	return out, err
}

// echoScan passes a body on as it arrives and searches it for the tokens.
// Characters at the end that a token could be made of wait for the next
// ones (waits), so no token passes even when it comes in pieces; everything
// else, such as a line with its newline, goes on at once. On a match it stops and fails, which ends the answer
// broken, not complete.
type echoScan struct {
	src    io.ReadCloser
	tokens echoTokens
	atEnd  func()
	in     []byte // one read from src
	buf    []byte // searched and not yet passed on
	held   int    // bytes at the end of buf that wait
	err    error
}

func (s *echoScan) Read(p []byte) (int, error) {
	for {
		if n := copy(p, s.buf[:len(s.buf)-s.held]); n > 0 {
			s.buf = s.buf[n:]
			return n, nil
		}
		if s.err != nil || len(p) == 0 {
			return 0, s.err
		}
		if s.in == nil {
			s.in = make([]byte, 32<<10)
		}
		n, err := s.src.Read(s.in)
		s.buf = append(s.buf, s.in[:n]...)
		if s.tokens.in(s.buf) {
			s.buf, s.held, s.err = nil, 0, errEcho
			_ = s.src.Close()
			return 0, errEcho
		}
		s.held = s.tokens.waits(s.buf)
		if err != nil {
			if err == io.EOF {
				s.atEnd()
			} else { // broken off: what waits is not passed on
				s.buf = s.buf[:len(s.buf)-s.held]
			}
			s.held, s.err = 0, err
		}
	}
}

func (s *echoScan) Close() error { return s.src.Close() }

// echoWriter keeps an early answer (a 1xx before the real one) whose
// headers hold a token from being passed on.
type echoWriter struct {
	http.ResponseWriter
	tokens echoTokens
}

func (w echoWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w echoWriter) WriteHeader(code int) {
	if code >= 100 && code < 200 && code != http.StatusSwitchingProtocols && w.tokens.inHeader(w.Header()) {
		return
	}
	w.ResponseWriter.WriteHeader(code)
}
