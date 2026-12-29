package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"mime"
	"net"
	"net/http"
	"net/http/httputil"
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

// The az channel lets az on the Mac use this vault's Azure sign-in. az is
// pointed at the channel as its HTTPS proxy and trusts this vault's own
// certificate authority, so the proxy reads each request inside the vault:
//
//   - Sign-in hosts are answered here and never reached: az gets
//     placeholder tokens that name an audience.
//   - A request with one of our placeholders gets the vault's token for that
//     audience, only when the host belongs to it (audiences.go).
//   - Anything else goes on as it is, without a token of the vault's.
//
// Requests leave through the vault's egress, so its network rules decide
// which hosts can be reached. No reply, error or log holds a real token
// the proxy added: a method Azure's services do not use is refused before
// a token is read, and an answer that holds a token the proxy added to its
// request is not passed on.

// loginHosts are Microsoft's sign-in hosts az may ask.
var loginHosts = map[string]bool{
	"login.microsoftonline.com": true,
	"login.microsoft.com":       true,
	"login.windows.net":         true,
	"sts.windows.net":           true,
}

// macMethods are the methods az sends inside a tunnel (az rest can send
// OPTIONS). Anything else (TRACE, CONNECT, a made-up one) is refused
// before a token is read.
var macMethods = map[string]bool{
	http.MethodGet: true, http.MethodHead: true, http.MethodPost: true,
	http.MethodPut: true, http.MethodPatch: true, http.MethodDelete: true,
	http.MethodOptions: true,
}

const (
	// tokenMargin is how long before its expiry a cached token is dropped.
	// az itself renews one with less than five minutes left.
	tokenMargin = 2 * time.Minute
	// maxFormBody bounds the small forms the proxy reads itself.
	maxFormBody = 256 << 10
)

var tenantName = regexp.MustCompile(`^[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}$`)

type macToken struct {
	mu  sync.Mutex
	tok string
	exp time.Time
}

// macState is what the daemon keeps for az on the Mac.
type macState struct {
	// on is the person's switch. Off, the default, the proxy serves nothing.
	on atomic.Bool

	idMu sync.Mutex
	id   *macIdentity

	tokMu sync.Mutex
	toks  map[string]*macToken
}

func (d *daemon) macIdentity() (*macIdentity, error) {
	d.mac.idMu.Lock()
	defer d.mac.idMu.Unlock()
	if d.mac.id == nil {
		dir := d.cfg.DataDir
		if dir == "" {
			dir = d.cfg.ConfigDir
		}
		id, err := openMacIdentity(filepath.Join(dir, "mac"))
		if err != nil {
			return nil, err
		}
		d.mac.id = id
	}
	return d.mac.id, nil
}

// endMacPlaceholders ends every placeholder az on the Mac was given.
func (d *daemon) endMacPlaceholders() error {
	id, err := d.macIdentity()
	if err != nil {
		return err
	}
	return id.endPlaceholders()
}

// forgetMacTokens drops the cached tokens: a sign-in, sign-out or Refresh
// makes the next request ask az again.
func (d *daemon) forgetMacTokens() {
	d.mac.tokMu.Lock()
	d.mac.toks = nil
	d.mac.tokMu.Unlock()
}

func (d *daemon) macTokenSlot(key string) *macToken {
	d.mac.tokMu.Lock()
	defer d.mac.tokMu.Unlock()
	if d.mac.toks == nil {
		d.mac.toks = map[string]*macToken{}
	}
	t := d.mac.toks[key]
	if t == nil {
		t = &macToken{}
		d.mac.toks[key] = t
	}
	return t
}

// macTokenFor returns the vault's token for one audience and tenant. Many
// requests at once run az once.
func (d *daemon) macTokenFor(a audience, tenant string) (string, error) {
	t := d.macTokenSlot(a.resource + " " + tenant)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.tok != "" && time.Now().Before(t.exp) {
		return t.tok, nil
	}
	// Not the request's context: others may be waiting for this answer.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	tok, exp, err := d.az.accessToken(ctx, a.resource, tenant)
	if err != nil {
		return "", err
	}
	t.tok, t.exp = tok, exp.Add(-tokenMargin)
	return tok, nil
}

// macError answers in the shape Azure's services use, so az prints message.
func macError(w http.ResponseWriter, code int, message string) {
	message = "credential-vault: " + message
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"error":   map[string]string{"code": "CredentialVault", "message": message},
		"message": message,
	})
}

// quietLog drops net/http's own messages: they can quote a request.
var quietLog = log.New(io.Discard, "", 0)

// target is where a tunnel from az leads.
type target struct{ host, port string }

func (t target) address() string { return net.JoinHostPort(t.host, t.port) }

// authority is the Host header's form.
func (t target) authority() string {
	if t.port == "443" {
		if strings.Contains(t.host, ":") {
			return "[" + t.host + "]"
		}
		return t.host
	}
	return t.address()
}

type targetKey struct{}

// tunnelConn is one tunnel after TLS, with the host az asked for.
type tunnelConn struct {
	*tls.Conn
	to target
}

// tunnels hands accepted tunnels to the inner server.
type tunnels struct {
	ch   chan net.Conn
	done chan struct{}
	addr net.Addr
}

func (t *tunnels) Accept() (net.Conn, error) {
	select {
	case c := <-t.ch:
		return c, nil
	case <-t.done:
		return nil, net.ErrClosed
	}
}
func (t *tunnels) Close() error   { return nil }
func (t *tunnels) Addr() net.Addr { return t.addr }

// prefixConn gives back bytes read ahead of the TLS handshake.
type prefixConn struct {
	net.Conn
	r io.Reader
}

func (c prefixConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveMac serves the az channel on ln until ctx ends.
func serveMac(ctx context.Context, ln net.Listener, d *daemon) error {
	id, err := d.macIdentity()
	if err != nil {
		return err
	}
	transport, err := d.macTransport()
	if err != nil {
		return err
	}
	tun := &tunnels{ch: make(chan net.Conn), done: make(chan struct{}), addr: ln.Addr()}
	inner := &http.Server{
		Handler:           &macProxy{d: d, id: id, transport: transport},
		ReadHeaderTimeout: 30 * time.Second,
		IdleTimeout:       2 * time.Minute,
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			if t, ok := c.(tunnelConn); ok {
				ctx = context.WithValue(ctx, targetKey{}, t.to)
			}
			return ctx
		},
		ErrorLog: quietLog,
	}
	outer := &http.Server{
		Handler:           connectHandler(id, tun),
		ReadHeaderTimeout: 30 * time.Second,
		ErrorLog:          quietLog,
	}
	go func() { _ = inner.Serve(tun) }()
	go func() {
		<-ctx.Done()
		_ = outer.Close()
	}()
	err = outer.Serve(ln)
	close(tun.done)
	_ = inner.Close()
	transport.CloseIdleConnections()
	if err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
		return err
	}
	return nil
}

// connectHandler accepts CONNECT, and only that: a page in a browser cannot
// send one. Every host is accepted here so that a refusal can be told to az
// inside the tunnel, in words, instead of as a failed proxy.
func connectHandler(id *macIdentity, tun *tunnels) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			macError(w, http.StatusMethodNotAllowed, "this address only serves az")
			return
		}
		to, ok := parseTarget(r.Host)
		if !ok {
			macError(w, http.StatusBadRequest, "az asked for an address the vault cannot read")
			return
		}
		cert, err := id.leaf(to.host)
		if err != nil {
			macError(w, http.StatusInternalServerError, "no certificate could be made for "+to.host)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			macError(w, http.StatusInternalServerError, "the connection cannot be tunnelled")
			return
		}
		conn, buf, err := hj.Hijack()
		if err != nil {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection established\r\n\r\n"); err != nil {
			_ = conn.Close()
			return
		}
		if n := buf.Reader.Buffered(); n > 0 {
			ahead, _ := buf.Reader.Peek(n)
			conn = prefixConn{Conn: conn, r: io.MultiReader(bytes.NewReader(bytes.Clone(ahead)), conn)}
		}
		tc := tunnelConn{to: to, Conn: tls.Server(conn, &tls.Config{
			Certificates: []tls.Certificate{*cert},
			MinVersion:   tls.VersionTLS12,
			NextProtos:   []string{"http/1.1"},
		})}
		select {
		case tun.ch <- tc:
		case <-tun.done:
			_ = conn.Close()
		}
	})
}

var hostName = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?$`)

func parseTarget(hostport string) (target, bool) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return target{}, false
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
		return target{}, false
	}
	if net.ParseIP(host) == nil && (len(host) > 253 || !hostName.MatchString(host) || strings.Contains(host, "..")) {
		return target{}, false
	}
	return target{host: host, port: port}, true
}

// refusedError is the vault's egress refusing a host.
type refusedError struct{ address string }

func (e *refusedError) Error() string { return "no network rule for " + e.address }

// macTransport reaches Azure through the vault's egress. HTTP/1.1 only, so
// websockets and other upgrades work on every connection.
func (d *daemon) macTransport() (*http.Transport, error) {
	t := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout: 30 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		TLSNextProto:        map[string]func(string, *tls.Conn) http.RoundTripper{},
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, req *http.Request, resp *http.Response) error {
			if resp.StatusCode == http.StatusForbidden {
				return &refusedError{address: req.Host}
			}
			return nil
		},
	}
	if d.cfg.HTTPSProxy != "" {
		raw := d.cfg.HTTPSProxy
		if !strings.Contains(raw, "://") {
			raw = "http://" + raw
		}
		u, err := url.Parse(raw)
		if err != nil {
			return nil, errors.New("HTTPS_PROXY is not an address")
		}
		t.Proxy = http.ProxyURL(u)
	}
	if d.cfg.SSLCertFile != "" {
		raw, err := os.ReadFile(d.cfg.SSLCertFile)
		if err != nil {
			return nil, fmt.Errorf("SSL_CERT_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(raw) {
			return nil, errors.New("SSL_CERT_FILE holds no certificate")
		}
		t.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return t, nil
}

// macProxy handles the requests inside the tunnels.
type macProxy struct {
	d         *daemon
	id        *macIdentity
	transport http.RoundTripper
}

func (p *macProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	to, ok := r.Context().Value(targetKey{}).(target)
	if !ok {
		macError(w, http.StatusBadRequest, "az asked for an address the vault cannot read")
		return
	}
	if !p.d.mac.on.Load() {
		macError(w, http.StatusForbidden, "az in Terminal is switched off for vault "+p.d.cfg.Vault+". Switch it on in its Azure CLI tab.")
		return
	}
	if !macMethods[r.Method] {
		macError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if loginHosts[to.host] {
		p.login(w, r, to.host)
		return
	}
	sw, err := p.swapHeaders(to, r.Header)
	if err == nil && isRegistryExchange(to, r) {
		err = p.swapExchange(r, to, sw)
	}
	if err != nil {
		var se *swapError
		if errors.As(err, &se) {
			macError(w, se.code, se.message)
			return
		}
		macError(w, http.StatusBadRequest, "the request could not be read")
		return
	}
	added := newEchoTokens(sw.tokens...)
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			// The tunnel's host decides, never the Host header.
			pr.Out.URL.Scheme = "https"
			pr.Out.URL.Host = to.address()
			pr.Out.Host = to.authority()
			// Signed links must arrive exactly as az wrote them.
			pr.Out.URL.RawQuery = pr.In.URL.RawQuery
			for _, h := range []string{"Cookie", "Proxy-Authorization"} {
				pr.Out.Header.Del(h)
			}
			for name, v := range sw.headers {
				pr.Out.Header[name] = v
			}
			if len(added) > 0 {
				// The transport asks for gzip and undoes it, so the answer
				// to a request with a token of the vault's can be read here.
				pr.Out.Header.Del("Accept-Encoding")
			}
		},
		Transport:     p.transport,
		FlushInterval: -1,
		ErrorLog:      quietLog,
		ModifyResponse: func(resp *http.Response) error {
			resp.Header.Del("Set-Cookie")
			if resp.StatusCode == http.StatusUnauthorized && sw.used {
				p.d.forgetMacTokens() // the next request asks az for a new one
			}
			return checkEcho(resp, added)
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var refused *refusedError
			var echo echoError
			switch {
			case errors.As(err, &echo):
				macError(w, http.StatusBadGateway, "the answer from "+to.host+" "+string(echo)+", so it was not passed on")
			case errors.As(err, &refused):
				macError(w, http.StatusForbidden, "vault "+p.d.cfg.Vault+" has no network rule for "+to.address()+". Add one in the vault's Rules tab, then run the command again.")
			case r.Context().Err() != nil:
				// az went away; nobody reads this.
				w.WriteHeader(http.StatusBadGateway)
			default:
				macError(w, http.StatusBadGateway, to.host+" could not be reached from vault "+p.d.cfg.Vault+".")
			}
		},
	}
	rp.ServeHTTP(echoWriter{w, added}, r)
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

// swapError is a refusal az shows to the person.
type swapError struct {
	code    int
	message string
}

func (e *swapError) Error() string { return e.message }

// swapped is what replaces the request's own headers.
type swapped struct {
	headers map[string][]string
	used    bool // a token of the vault's is in the request
	// tokens are the vault's tokens that were put in the request.
	tokens []string
}

const auxHeader = "X-Ms-Authorization-Auxiliary"

// swapHeaders finds our placeholders in the request's credentials and
// returns the headers to send instead. Credentials that are not ours (a
// signed link's key, a registry's own token) go on unchanged and never
// earn a token.
func (p *macProxy) swapHeaders(to target, h http.Header) (*swapped, error) {
	out := &swapped{headers: map[string][]string{}}
	auths := h.Values("Authorization")
	for _, v := range auths {
		tok, found, err := p.swapCredential(to, v)
		if err != nil {
			return nil, err
		}
		if !found {
			continue
		}
		if len(auths) != 1 {
			return nil, &swapError{http.StatusBadRequest, "the request carries more than one sign-in"}
		}
		out.headers["Authorization"], out.used = []string{"Bearer " + tok}, true
		out.tokens = append(out.tokens, tok)
	}
	// Work across tenants sends further tokens, comma separated.
	if aux := h.Values(auxHeader); strings.Contains(strings.Join(aux, ","), placeholderMark) {
		var list []string
		for _, one := range strings.Split(strings.Join(aux, ","), ",") {
			one = strings.TrimSpace(one)
			tok, found, err := p.swapCredential(to, one)
			if err != nil {
				return nil, err
			}
			if found {
				one, out.used = "Bearer "+tok, true
				out.tokens = append(out.tokens, tok)
			}
			list = append(list, one)
		}
		out.headers[auxHeader] = []string{strings.Join(list, ", ")}
	}
	return out, nil
}

// swapCredential reads one credential: Bearer, or Basic with the token as
// the password (the azure-devops extension). found is false when it is not
// one of our placeholders.
func (p *macProxy) swapCredential(to target, v string) (tok string, found bool, err error) {
	kind, val, _ := strings.Cut(strings.TrimSpace(v), " ")
	val = strings.TrimSpace(val)
	if strings.EqualFold(kind, "Basic") {
		raw, err := base64.StdEncoding.DecodeString(val)
		if err != nil {
			return "", false, nil
		}
		_, val, _ = strings.Cut(string(raw), ":")
	} else if !strings.EqualFold(kind, "Bearer") {
		if strings.Contains(val, placeholderMark) {
			return "", true, &swapError{http.StatusUnauthorized, "az sent its placeholder in a form the vault does not know"}
		}
		return "", false, nil
	}
	return p.swapToken(to, val, func(a audience) bool { return a.serves(to.host) })
}

// swapToken returns the vault's token for one of our placeholders, when
// allowed says its audience may go to this host.
func (p *macProxy) swapToken(to target, placeholder string, allowed func(audience) bool) (string, bool, error) {
	claims, ours, err := p.id.readPlaceholder(placeholder, p.d.cfg.Now())
	if !ours {
		return "", false, nil
	}
	if errors.Is(err, errExpiredPlaceholder) {
		return "", true, &swapError{http.StatusUnauthorized, "the placeholder az sent has expired. Run the command again: az gets a new one by itself."}
	}
	if err != nil {
		return "", true, &swapError{http.StatusUnauthorized, "az sent a placeholder that vault " + p.d.cfg.Vault + " did not make. Run the command again in a new Terminal window."}
	}
	a, known := audienceFor(claims.Audience)
	if !known {
		return "", true, &swapError{http.StatusForbidden, "the vault gives no token for " + claims.Audience + ". Use az in the vault's Shell tab for this one."}
	}
	if to.port != "443" || !allowed(a) {
		return "", true, &swapError{http.StatusForbidden, "the vault does not send a token for " + claims.Audience + " to " + to.address() + ". Use az in the vault's Shell tab for this one."}
	}
	tok, err := p.d.macTokenFor(a, claims.Tenant)
	if err != nil {
		return "", true, &swapError{http.StatusUnauthorized, "vault " + p.d.cfg.Vault + ": " + err.Error()}
	}
	return tok, true, nil
}

// isRegistryExchange is az acr login: it sends an Azure token in a form, to
// be exchanged for the registry's own.
func isRegistryExchange(to target, r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == "/oauth2/exchange" && strings.HasSuffix(to.host, ".azurecr.io")
}

func (p *macProxy) swapExchange(r *http.Request, to target, sw *swapped) error {
	form, err := readForm(r)
	if err != nil {
		return err
	}
	body := form.Encode()
	tok, found, err := p.swapToken(to, form.Get("access_token"), func(a audience) bool {
		return a.serves(to.host) || a.resource == audiences[0].resource // registries take Resource Manager's token here
	})
	if err != nil {
		return err
	}
	if found {
		form.Set("access_token", tok)
		body, sw.used = form.Encode(), true
		sw.tokens = append(sw.tokens, tok)
	}
	r.Body = io.NopCloser(strings.NewReader(body))
	r.ContentLength = int64(len(body))
	r.TransferEncoding = nil
	return nil
}

func readForm(r *http.Request) (url.Values, error) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxFormBody+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxFormBody {
		return nil, errors.New("form too large")
	}
	return url.ParseQuery(string(raw))
}

// login answers az's sign-in requests inside the vault. Only our refresh
// placeholder gets anything, and what it gets is another placeholder.
func (p *macProxy) login(w http.ResponseWriter, r *http.Request, host string) {
	tenant, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rest = strings.TrimSuffix(rest, "/")
	base := "https://" + host + "/" + url.PathEscape(tenant)
	switch {
	case r.Method == http.MethodGet && rest == "discovery/instance":
		answerJSON(w, http.StatusOK, map[string]any{
			"tenant_discovery_endpoint": base + "/v2.0/.well-known/openid-configuration",
			"api-version":               "1.1",
			"metadata": []any{map[string]any{
				"preferred_network": "login.microsoftonline.com",
				"preferred_cache":   "login.windows.net",
				"aliases":           []string{"login.microsoftonline.com", "login.windows.net", "login.microsoft.com", "sts.windows.net"},
			}},
		})
	case r.Method == http.MethodGet && strings.HasSuffix(rest, ".well-known/openid-configuration"):
		issuer := tenant
		if !tenantName.MatchString(tenant) {
			issuer = "{tenantid}"
		}
		answerJSON(w, http.StatusOK, map[string]any{
			"issuer":                        "https://" + host + "/" + issuer + "/v2.0",
			"authorization_endpoint":        base + "/oauth2/v2.0/authorize",
			"token_endpoint":                base + "/oauth2/v2.0/token",
			"device_authorization_endpoint": base + "/oauth2/v2.0/devicecode",
		})
	case r.Method == http.MethodPost && rest == "oauth2/v2.0/token":
		p.token(w, r, tenant)
	default:
		p.loginRefused(w, "sign in to Azure from vault "+p.d.cfg.Vault+"'s Azure CLI tab, not from Terminal.")
	}
}

func (p *macProxy) loginRefused(w http.ResponseWriter, message string) {
	answerJSON(w, http.StatusBadRequest, map[string]any{"error": "access_denied", "error_description": "credential-vault: " + message})
}

// placeholderLife is how long an access placeholder works. az asks for the
// next one with its refresh placeholder.
var placeholderLife = time.Hour

func (p *macProxy) token(w http.ResponseWriter, r *http.Request, tenant string) {
	form, err := readForm(r)
	if err != nil {
		p.loginRefused(w, "the token request could not be read.")
		return
	}
	refresh := form.Get("refresh_token")
	if form.Get("grant_type") == "refresh_token" && strings.HasPrefix(refresh, placeholderMark) && !p.id.isRefreshPlaceholder(refresh) {
		p.loginRefused(w, "the sign-in in vault "+p.d.cfg.Vault+" or its switch for az in Terminal has changed since this az started. Run the command again.")
		return
	}
	if form.Get("grant_type") != "refresh_token" || !p.id.isRefreshPlaceholder(refresh) {
		p.loginRefused(w, "sign in to Azure from vault "+p.d.cfg.Vault+"'s Azure CLI tab, not from Terminal.")
		return
	}
	if t := form.Get("token_type"); t != "" && !strings.EqualFold(t, "Bearer") {
		p.loginRefused(w, "the vault does not give "+t+" tokens. Use az in the vault's Shell tab for this one.")
		return
	}
	aud := ""
	for _, s := range strings.Fields(form.Get("scope")) {
		if a, ok := strings.CutSuffix(s, "/.default"); ok {
			aud = a
		} else if i := strings.LastIndexByte(s, '/'); aud == "" && i > len("https://") {
			aud = s[:i]
		}
	}
	if aud == "" {
		p.loginRefused(w, "the token request names no audience.")
		return
	}
	if !tenantName.MatchString(tenant) {
		tenant = "" // common, organizations: the vault's own
	}
	life, now := placeholderLife, p.d.cfg.Now()
	tok, err := p.id.accessPlaceholder(placeholderClaims{Audience: aud, Tenant: tenant, Issued: now.Unix(), Expires: now.Add(life).Unix()})
	if err != nil {
		p.loginRefused(w, "no placeholder could be made.")
		return
	}
	answerJSON(w, http.StatusOK, map[string]any{
		"token_type": "Bearer", "scope": form.Get("scope"), "expires_in": int(life / time.Second),
		"access_token": tok, "refresh_token": refresh, "foci": "1",
	})
}

func answerJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
