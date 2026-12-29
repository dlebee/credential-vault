package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
	"slices"
	"strings"
	"time"
)

// The api channel lets wrangler on the computer use this vault's sign-in.
// wrangler sends every API call to the channel's address, with a placeholder
// as its token. This proxy puts the vault's access token where the placeholder is,
// renewed when needed, and sends the call to Cloudflare through the vault's egress.
// The placeholder works only while wrangler in Terminal is switched on for this
// vault (switch.go).
//
// Uploads of files carry a short-lived token that Cloudflare gave wrangler for
// that upload. Any credential that is not the placeholder goes on as it is.
//
// The vault's token never comes back: a method Cloudflare's API does not use
// is refused before the token is read, and an answer that holds the token is
// not passed on.

const (
	apiPath    = "/client/v4/"
	verifyPath = apiPath + "user/tokens/verify"
	// placeholderMark is how every vault's placeholder begins.
	placeholderMark = "cv-vault-"
)

// apiMethods are the methods wrangler uses on Cloudflare's API. Anything else
// (TRACE, CONNECT, a made-up one) is refused before the token is read.
var apiMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
}

// addedToken is where a request keeps the vault's token the proxy put in
// it, so that the answer can be checked for it.
type addedToken struct{}

// apiError answers in the shape of Cloudflare's API: wrangler shows only that.
func apiError(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"success": false, "result": nil, "messages": []any{},
		"errors": []any{map[string]any{"code": code, "message": "credential-vault: " + msg}},
	})
}

func (d *daemon) apiHandler() http.Handler {
	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.Out.URL.Scheme, pr.Out.URL.Host, pr.Out.Host = "https", "api.cloudflare.com", "api.cloudflare.com"
			for _, h := range []string{"Cookie", "Proxy-Authorization", "X-Auth-Key", "X-Auth-Email", "X-Auth-User-Service-Key", "Forwarded"} {
				pr.Out.Header.Del(h)
			}
			if _, added := pr.In.Context().Value(addedToken{}).(echoTokens); added {
				// The vault's transport asks for gzip and undoes it, so the
				// answer can be read here.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		Transport:     d.upstream,
		FlushInterval: -1,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			added, _ := resp.Request.Context().Value(addedToken{}).(echoTokens)
			return checkEcho(resp, added)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			var refusal echoError
			if errors.As(err, &refusal) {
				apiError(w, http.StatusBadGateway, "the answer from api.cloudflare.com "+string(refusal)+", so it was not passed on")
				return
			}
			apiError(w, http.StatusBadGateway, "Cloudflare could not be reached from vault "+d.vault)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !apiMethods[r.Method] {
			apiError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		// A web page that got its own name to lead here is not wrangler.
		if host, _, err := net.SplitHostPort(r.Host); err != nil || (host != "127.0.0.1" && host != "localhost") {
			apiError(w, http.StatusForbidden, "this address is only for wrangler on this computer")
			return
		}
		if !strings.HasPrefix(r.URL.Path, apiPath) || strings.Contains(r.URL.Path, "/../") {
			apiError(w, http.StatusNotFound, "this is not an address of Cloudflare's API")
			return
		}
		scheme, sent, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if sent == "" || !strings.EqualFold(scheme, "Bearer") {
			apiError(w, http.StatusUnauthorized, "the request has no token")
			return
		}
		ours := strings.HasPrefix(sent, placeholderMark)
		if ours && !d.mac.isOn(r.Context()) {
			apiError(w, http.StatusForbidden, "wrangler in Terminal is switched off for vault "+d.vault+". Open a new terminal, or switch it on in the vault's Wrangler tab")
			return
		}
		hold, err := d.placeholder()
		if err != nil {
			apiError(w, http.StatusInternalServerError, err.Error())
			return
		}
		if ours && subtle.ConstantTimeCompare([]byte(sent), []byte(hold)) == 1 {
			tok, err := d.accessToken(r.Context(), "")
			switch {
			case errors.Is(err, errUnreachable):
				apiError(w, http.StatusBadGateway, "Cloudflare could not be reached from vault "+d.vault)
				return
			case errors.Is(err, errEnded), errors.Is(err, errRejected), err == nil && tok == "":
				apiError(w, http.StatusUnauthorized, "not signed in to Cloudflare in vault "+d.vault+". Sign in from its Wrangler tab")
				return
			case err != nil:
				apiError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if r.URL.Path == verifyPath {
				// wrangler asks this about any token from the environment.
				// Cloudflare answers it for API tokens only.
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":true,"errors":[],"messages":[],"result":{"id":"credential-vault","status":"active"}}`)
				return
			}
			r.Header.Set("Authorization", "Bearer "+tok)
			added := newEchoTokens(tok)
			r = r.WithContext(context.WithValue(r.Context(), addedToken{}, added))
			w = echoWriter{w, added}
		} else if ours && hold == "" {
			// The switch is on and the vault has nothing to compare with: a
			// new terminal would be sent here with the same settings.
			apiError(w, http.StatusUnauthorized, "vault "+d.vault+" no longer has what this terminal signs in with. In its Wrangler tab, switch \"Use this sign-in for wrangler in Terminal\" off and on again, then open a new terminal")
			return
		} else if ours {
			apiError(w, http.StatusUnauthorized, "this terminal has an old address for the vault. Open a new one")
			return
		}
		proxy.ServeHTTP(w, r)
	})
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

// serveAPI serves the proxy on ln until ctx ends.
func (d *daemon) serveAPI(ctx context.Context, ln net.Listener) error {
	srv := &http.Server{Handler: d.apiHandler(), ReadHeaderTimeout: 30 * time.Second}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}
