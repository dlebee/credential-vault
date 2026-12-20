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
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	jsonrpcVersion     = "2.0"
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	maxControlLine     = 1 << 20
)

// config is the daemon's runtime settings, taken from the environment.
type config struct {
	Vault         string
	ControlSocket string
	APISocket     string
	SecretSocket  string
	DataDir       string
	Now           func() time.Time
	state         *helloRuntime
}

type helloRuntime struct {
	mu    sync.Mutex
	pings int
}

func (cfg *config) runtime() *helloRuntime {
	if cfg.state == nil {
		cfg.state = &helloRuntime{}
	}
	return cfg.state
}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		APISocket:     strings.TrimSpace(getenv("CV_CHANNEL_API_SOCKET")),
		SecretSocket:  strings.TrimSpace(getenv("CV_CHANNEL_SECRET_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		Now:           time.Now,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.APISocket == "" {
		return config{}, errors.New("CV_CHANNEL_API_SOCKET is empty")
	}
	if cfg.DataDir == "" {
		return config{}, errors.New("CV_DATA_DIR is empty")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return cfg, nil
}

// serve listens on the control and API sockets until ctx is cancelled.
func serve(ctx context.Context, cfg config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.loadState(); err != nil {
		return err
	}
	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := removeStaleSocket(cfg.APISocket); err != nil {
		return fmt.Errorf("api socket: %w", err)
	}

	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

	api, err := net.Listen("unix", cfg.APISocket)
	if err != nil {
		return fmt.Errorf("listen api: %w", err)
	}
	defer api.Close()
	defer os.Remove(cfg.APISocket)

	var secretLn net.Listener
	if cfg.SecretSocket != "" {
		if err := removeStaleSocket(cfg.SecretSocket); err != nil {
			return fmt.Errorf("secret socket: %w", err)
		}
		secretLn, err = net.Listen("unix", cfg.SecretSocket)
		if err != nil {
			return fmt.Errorf("listen secret: %w", err)
		}
		defer secretLn.Close()
		defer os.Remove(cfg.SecretSocket)
	}

	httpSrv := &http.Server{
		Handler:           apiHandler(cfg.Vault),
		ReadHeaderTimeout: 5 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	n := 2
	if secretLn != nil {
		n++
	}
	errc := make(chan error, n)
	go func() {
		err := httpSrv.Serve(api)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errc <- fmt.Errorf("api: %w", err)
			return
		}
		errc <- nil
	}()
	go func() {
		errc <- serveControl(ctx, control, &cfg)
	}()
	if secretLn != nil {
		go func() {
			errc <- serveSecret(ctx, secretLn)
		}()
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = control.Close()
		_ = api.Close()
		if secretLn != nil {
			_ = secretLn.Close()
		}
		for i := 0; i < n; i++ {
			<-errc
		}
		return nil
	case err := <-errc:
		_ = httpSrv.Close()
		_ = control.Close()
		_ = api.Close()
		if secretLn != nil {
			_ = secretLn.Close()
		}
		for i := 1; i < n; i++ {
			<-errc
		}
		if err != nil {
			return err
		}
		return errors.New("server stopped")
	}
}

func serveSecret(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("secret accept: %w", err)
		}
		go func() {
			defer conn.Close()
			var hdr [4]byte
			if _, err := io.ReadFull(conn, hdr[:]); err != nil {
				return
			}
			n := binary.BigEndian.Uint32(hdr[:])
			if n > 64<<10 {
				return
			}
			body := make([]byte, n)
			if _, err := io.ReadFull(conn, body); err != nil {
				return
			}
			writeTestSecret(body)
			_, _ = io.WriteString(conn, "ok\n")
		}()
	}
}

func apiHandler(vault string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = fmt.Fprintf(w, "hello from %s\n", vault)
	})
	return mux
}

func serveControl(ctx context.Context, ln net.Listener, cfg *config) error {
	var wg sync.WaitGroup
	defer wg.Wait()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return fmt.Errorf("control accept: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveControlConn(conn, cfg)
		}()
	}
}

type controlConn struct {
	conn net.Conn
	mu   sync.Mutex
}

func (c *controlConn) write(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(append(b, '\n'))
	return err
}

func serveControlConn(conn net.Conn, cfg *config) {
	defer conn.Close()
	out := &controlConn{conn: conn}
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		line := append([]byte(nil), in.Bytes()...)
		reply := handleRPC(line, cfg)
		if reply != nil {
			if err := out.write(reply); err != nil {
				return
			}
		}
		if isCheck(line) {
			go finishCheck(out, cfg)
		}
	}
}

func isCheck(line []byte) bool {
	var req rpcRequest
	if err := json.Unmarshal(bytesTrimSpace(line), &req); err != nil {
		return false
	}
	return req.Method == "check" && len(req.ID) > 0
}

func finishCheck(out *controlConn, cfg *config) {
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	note, err := json.Marshal(map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  "checkDone",
		"params": map[string]any{
			"pong":  true,
			"vault": cfg.Vault,
			"time":  now().UTC().Format(time.RFC3339),
		},
	})
	if err != nil {
		return
	}
	_ = out.write(note)
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params"`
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

func handleRPC(line []byte, cfg *config) []byte {
	line = bytesTrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      json.RawMessage("null"),
			Error:   &rpcError{Code: codeParseError, Message: "parse error"},
		})
	}
	if req.JSONRPC != jsonrpcVersion || req.Method == "" {
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		if len(req.ID) == 0 {
			return nil
		}
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      id,
			Error:   &rpcError{Code: codeInvalidRequest, Message: "invalid request"},
		})
	}
	if len(req.ID) == 0 {
		// Notification: no reply.
		return nil
	}

	switch req.Method {
	case "ping":
		now := cfg.Now
		if now == nil {
			now = time.Now
		}
		pings := cfg.bumpPings()
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      req.ID,
			Result: map[string]any{
				"pong":  true,
				"vault": cfg.Vault,
				"time":  now().UTC().Format(time.RFC3339),
				"pings": pings,
			},
		})
	case "check":
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      req.ID,
			Result:  map[string]any{"started": true},
		})
	case "fetch":
		var params struct {
			Host string `json:"host"`
		}
		if len(req.Params) > 0 {
			_ = json.Unmarshal(req.Params, &params)
		}
		if params.Host == "" {
			params.Host = "api.github.com"
		}
		status, err := fetchHost(params.Host)
		if err != nil {
			return marshalRPC(rpcResponse{
				JSONRPC: jsonrpcVersion,
				ID:      req.ID,
				Error:   &rpcError{Code: codeMethodNotFound, Message: err.Error()},
			})
		}
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      req.ID,
			Result:  map[string]any{"ok": true, "status": status},
		})
	default:
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: codeMethodNotFound, Message: "method not found"},
		})
	}
}

func fetchHost(host string) (int, error) {
	client := &http.Client{Timeout: 15 * time.Second, Transport: fetchTransport()}
	resp, err := client.Get("https://" + host + "/user")
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, nil
}

// fetchTransport trusts SSL_CERT_FILE when it is set. macOS Go ignores that
// variable, and the engine tests point it at the fake internet CA.
func fetchTransport() http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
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
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return tr
}

func marshalRPC(resp rpcResponse) []byte {
	b, err := json.Marshal(resp)
	if err != nil {
		return []byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32603,"message":"internal error"}}`)
	}
	return b
}

func removeStaleSocket(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if info.Mode()&os.ModeSocket == 0 {
		return fmt.Errorf("%s exists and is not a socket", path)
	}
	if err := os.Remove(path); err != nil {
		return err
	}
	return nil
}

func bytesTrimSpace(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

type helloState struct {
	Pings int `json:"pings"`
}

func (cfg *config) statePath() string {
	return filepath.Join(cfg.DataDir, "state.json")
}

func (cfg *config) loadState() error {
	if cfg.DataDir == "" {
		return errors.New("CV_DATA_DIR is empty")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	body, err := os.ReadFile(cfg.statePath())
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("data dir: %w", err)
	}
	var st helloState
	if err := json.Unmarshal(body, &st); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	rt := cfg.runtime()
	rt.mu.Lock()
	rt.pings = st.Pings
	rt.mu.Unlock()
	return nil
}

func (cfg *config) bumpPings() int {
	rt := cfg.runtime()
	rt.mu.Lock()
	rt.pings++
	n := rt.pings
	rt.mu.Unlock()
	if cfg.DataDir == "" {
		return n
	}
	body, err := json.Marshal(helloState{Pings: n})
	if err != nil {
		return n
	}
	_ = os.WriteFile(cfg.statePath(), append(body, '\n'), 0o600)
	return n
}
