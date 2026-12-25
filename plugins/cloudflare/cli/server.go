package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	codeParseError     = -32700
	codeMethodNotFound = -32601
	codeInternalError  = -32603
	maxControlLine     = 1 << 20
	maxSecret          = 64 << 10
)

type daemon struct {
	vault    string
	control  string // sockets
	secret   string
	api      string
	dataDir  string
	upstream http.RoundTripper

	holdMu sync.Mutex
	hold   string // the placeholder

	mu          sync.Mutex
	busy        bool // a sign-in or a refresh runs
	signInError string
	known       *account // what the last check said, nil before one
	checked     time.Time
	conns       map[*controlConn]struct{}
}

func newDaemon(getenv func(string) string) (*daemon, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	d := &daemon{vault: env("CV_VAULT"), control: env("CV_CONTROL_SOCKET"), secret: env("CV_CHANNEL_SECRET_SOCKET"),
		api: env("CV_CHANNEL_API_SOCKET"), dataDir: env("CV_DATA_DIR"), conns: map[*controlConn]struct{}{}}
	for k, v := range map[string]string{"CV_VAULT": d.vault, "CV_CONTROL_SOCKET": d.control, "CV_DATA_DIR": d.dataDir} {
		if v == "" {
			return nil, errors.New(k + " is empty")
		}
	}
	if err := os.MkdirAll(d.dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	// HTTPS_PROXY, the vault's egress, comes with the default transport.
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if file := env("SSL_CERT_FILE"); file != "" {
		pem, err := os.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("SSL_CERT_FILE: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, errors.New("SSL_CERT_FILE has no certificates")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	d.upstream = tr
	return d, nil
}

// serve listens on the daemon's sockets until ctx is cancelled.
func (d *daemon) serve(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	type service struct {
		path string
		run  func(context.Context, net.Listener) error
	}
	var wg sync.WaitGroup
	errc := make(chan error, 3)
	for _, s := range []service{{d.control, d.serveControl}, {d.secret, d.serveSecret}, {d.api, d.serveAPI}} {
		if s.path == "" {
			continue
		}
		_ = os.Remove(s.path)
		ln, err := net.Listen("unix", s.path)
		if err != nil {
			cancel()
			wg.Wait()
			return fmt.Errorf("listen: %w", err)
		}
		wg.Go(func() {
			stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
			defer stop()
			errc <- s.run(ctx, ln)
		})
	}
	var err error
	select {
	case <-ctx.Done():
	case err = <-errc:
		if err == nil {
			err = errors.New("server stopped")
		}
	}
	cancel()
	wg.Wait()
	return err
}

func accept(ctx context.Context, ln net.Listener, serve func(net.Conn)) error {
	for {
		c, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			stop := context.AfterFunc(ctx, func() { _ = c.Close() })
			defer stop()
			serve(c)
		}()
	}
}

// serveSecret takes a token from the app's own prompt: a 4-byte length, then
// the token.
func (d *daemon) serveSecret(ctx context.Context, ln net.Listener) error {
	return accept(ctx, ln, func(c net.Conn) {
		var hdr [4]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxSecret {
			return
		}
		body := make([]byte, n)
		if _, err := io.ReadFull(c, body); err != nil {
			return
		}
		d.start(ctx, "signInDone", func() {
			msg := ""
			if err := d.signIn(ctx, body); err != nil {
				msg = err.Error()
			}
			clear(body)
			d.mu.Lock()
			d.signInError = msg
			d.mu.Unlock()
		})
		_, _ = io.WriteString(c, "ok\n")
	})
}

// start runs work in the background, one at a time, and tells the tab when it
// is done.
func (d *daemon) start(ctx context.Context, done string, work func()) {
	d.mu.Lock()
	if d.busy {
		d.mu.Unlock()
		return
	}
	d.busy = true
	d.mu.Unlock()
	go func() {
		work()
		d.mu.Lock()
		d.busy = false
		d.mu.Unlock()
		d.notify(done, d.status(ctx, false))
	}()
}

// status is what plugin.wasm draws. It never has the token.
type status struct {
	SignedIn    bool     `json:"signedIn"`
	Busy        bool     `json:"busy,omitempty"`
	Accounts    []string `json:"accounts"`
	Expires     string   `json:"expires,omitempty"`
	Error       string   `json:"error,omitempty"`
	SignInError string   `json:"signInError,omitempty"`
}

func (d *daemon) status(ctx context.Context, fresh bool) status {
	d.mu.Lock()
	st := status{Busy: d.busy, SignInError: d.signInError, Accounts: []string{}}
	known, checked := d.known, d.checked
	d.mu.Unlock()
	tok, err := d.token()
	if err != nil {
		st.Error = "the vault's disk could not be read"
		return st
	}
	if tok == "" {
		return st
	}
	st.SignedIn = true
	if known == nil || fresh || time.Since(checked) > checkFor {
		acc, err := d.check(ctx, tok)
		if err == nil {
			d.remember(acc)
			known = &acc
		} else {
			// The token stays: only the person signs out.
			st.Error = err.Error()
		}
	}
	if known != nil {
		st.Accounts, st.Expires = known.Names, known.Expires
	}
	return st
}

type controlConn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *controlConn) write(v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err = c.conn.Write(append(b, '\n'))
	return err
}

func (d *daemon) notify(method string, params any) {
	d.mu.Lock()
	conns := make([]*controlConn, 0, len(d.conns))
	for c := range d.conns {
		conns = append(conns, c)
	}
	d.mu.Unlock()
	for _, c := range conns {
		_ = c.write(map[string]any{"jsonrpc": "2.0", "method": method, "params": params})
	}
}

func (d *daemon) serveControl(ctx context.Context, ln net.Listener) error {
	return accept(ctx, ln, func(conn net.Conn) {
		out := &controlConn{conn: conn}
		d.mu.Lock()
		d.conns[out] = struct{}{}
		d.mu.Unlock()
		defer func() {
			d.mu.Lock()
			delete(d.conns, out)
			d.mu.Unlock()
		}()
		in := bufio.NewScanner(conn)
		in.Buffer(make([]byte, 0, 64<<10), maxControlLine)
		for in.Scan() {
			if reply := d.handle(ctx, in.Bytes()); reply != nil && out.write(reply) != nil {
				return
			}
		}
	})
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

func (d *daemon) handle(ctx context.Context, line []byte) *rpcResponse {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(line, &req); err != nil {
		return &rpcResponse{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{codeParseError, "parse error"}}
	}
	if len(req.ID) == 0 {
		return nil
	}
	out := &rpcResponse{JSONRPC: "2.0", ID: req.ID}
	fail := func(err error) { out.Error = &rpcError{codeInternalError, err.Error()} }
	switch req.Method {
	case "status":
		out.Result = d.status(ctx, false)
	case "refresh":
		d.start(ctx, "refreshDone", func() { d.status(ctx, true) })
		out.Result = map[string]bool{"started": true}
	case "signOut":
		if err := d.signOut(); err != nil {
			fail(errors.New("the token could not be removed"))
			break
		}
		out.Result = d.status(ctx, false)
	case "macSetup":
		hold, err := d.placeholder()
		if err != nil {
			fail(err)
			break
		}
		out.Result = map[string]string{"token": hold}
	case "uninstall":
		// The plugin is being removed; the supervisor deletes its folder.
		if err := d.signOut(); err != nil {
			fail(errors.New("the token could not be removed"))
			break
		}
		out.Result = map[string]bool{"signedOut": true}
	default:
		out.Error = &rpcError{codeMethodNotFound, "method not found"}
	}
	return out
}
