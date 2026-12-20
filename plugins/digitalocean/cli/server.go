package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"sync"
)

const (
	jsonrpcVersion     = "2.0"
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInternalError  = -32603
	maxControlLine     = 1 << 20
	maxSecret          = 64 << 10
)

// config is the daemon's runtime settings, taken from the environment.
type config struct {
	Vault         string
	ControlSocket string
	SecretSocket  string
	DataDir       string
	Doctl         string
	Runner        Runner

	mu          sync.Mutex
	signingIn   bool
	signInError string
	conns       map[*controlConn]struct{}
}

func configFromEnv(getenv func(string) string) (*config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := &config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		SecretSocket:  strings.TrimSpace(getenv("CV_CHANNEL_SECRET_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		Doctl:         extraDoctl(getenv),
		Runner:        execRunner{},
		conns:         map[*controlConn]struct{}{},
	}
	if cfg.Vault == "" {
		return nil, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return nil, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.DataDir == "" {
		return nil, errors.New("CV_DATA_DIR is empty")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	if err := os.Chmod(cfg.DataDir, 0o700); err != nil {
		return nil, fmt.Errorf("data dir: %w", err)
	}
	return cfg, nil
}

// serve listens on the control and secret sockets until ctx is cancelled.
func serve(ctx context.Context, cfg *config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	if cfg.Runner == nil {
		cfg.Runner = execRunner{}
	}
	if cfg.conns == nil {
		cfg.conns = map[*controlConn]struct{}{}
	}
	if cfg.DataDir == "" {
		return errors.New("CV_DATA_DIR is empty")
	}
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}

	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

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

	n := 1
	if secretLn != nil {
		n++
	}
	errc := make(chan error, n)
	go func() {
		errc <- serveControl(ctx, control, cfg)
	}()
	if secretLn != nil {
		go func() {
			errc <- serveSecret(ctx, secretLn, cfg)
		}()
	}

	select {
	case <-ctx.Done():
		_ = control.Close()
		if secretLn != nil {
			_ = secretLn.Close()
		}
		for i := 0; i < n; i++ {
			<-errc
		}
		return nil
	case err := <-errc:
		_ = control.Close()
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

func serveSecret(ctx context.Context, ln net.Listener, cfg *config) error {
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
			if n == 0 || n > maxSecret {
				return
			}
			body := make([]byte, n)
			if _, err := io.ReadFull(conn, body); err != nil {
				zero(body)
				return
			}
			cfg.beginSignIn(body)
			zero(body)
			_, _ = io.WriteString(conn, "ok\n")
		}()
	}
}

func (cfg *config) beginSignIn(token []byte) {
	cfg.mu.Lock()
	if cfg.signingIn {
		cfg.mu.Unlock()
		return
	}
	cfg.signingIn = true
	cfg.signInError = ""
	cfg.mu.Unlock()

	copied := append([]byte{}, token...)
	go func() {
		err := cfg.authInit(context.Background(), copied)
		zero(copied)
		cfg.mu.Lock()
		cfg.signingIn = false
		if err != nil {
			msg := err.Error()
			if msg != errRejectedToken && msg != errAuthFailed {
				msg = errAuthFailed
			}
			cfg.signInError = msg
		} else {
			cfg.signInError = ""
		}
		cfg.mu.Unlock()
		st := cfg.snapshot(context.Background())
		cfg.notify("signInDone", st)
	}()
}

func (cfg *config) beginRefresh() {
	go func() {
		st := cfg.snapshot(context.Background())
		cfg.notify("refreshDone", st)
	}()
}

func (cfg *config) beginSignOut() {
	go func() {
		_ = cfg.signOut(context.Background())
		cfg.mu.Lock()
		cfg.signInError = ""
		cfg.mu.Unlock()
		st := cfg.snapshot(context.Background())
		cfg.notify("signOutDone", st)
	}()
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

func (cfg *config) addConn(c *controlConn) {
	cfg.mu.Lock()
	if cfg.conns == nil {
		cfg.conns = map[*controlConn]struct{}{}
	}
	cfg.conns[c] = struct{}{}
	cfg.mu.Unlock()
}

func (cfg *config) removeConn(c *controlConn) {
	cfg.mu.Lock()
	delete(cfg.conns, c)
	cfg.mu.Unlock()
}

func (cfg *config) notify(method string, params any) {
	note, err := json.Marshal(map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return
	}
	cfg.mu.Lock()
	conns := make([]*controlConn, 0, len(cfg.conns))
	for c := range cfg.conns {
		conns = append(conns, c)
	}
	cfg.mu.Unlock()
	for _, c := range conns {
		_ = c.write(note)
	}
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
			serveControlConn(ctx, conn, cfg)
		}()
	}
}

func serveControlConn(ctx context.Context, conn net.Conn, cfg *config) {
	defer conn.Close()
	out := &controlConn{conn: conn}
	cfg.addConn(out)
	defer cfg.removeConn(out)
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		reply := handleRPC(ctx, in.Bytes(), cfg)
		if reply == nil {
			continue
		}
		if err := out.write(reply); err != nil {
			return
		}
	}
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

func handleRPC(ctx context.Context, line []byte, cfg *config) []byte {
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
		return nil
	}

	switch req.Method {
	case callClusterList:
		list, err := cfg.clusterList(ctx)
		if err != nil {
			return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: &rpcError{Code: codeInternalError, Message: err.Error()}})
		}
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: list})
	case callKubeconfig:
		var params struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.ID == "" {
			return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: &rpcError{Code: -32602, Message: "id is required"}})
		}
		kc, err := cfg.kubeconfig(ctx, params.ID)
		if err != nil {
			return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: &rpcError{Code: codeInternalError, Message: err.Error()}})
		}
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: kc})
	case "status":
		st := cfg.snapshot(ctx)
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: st})
	case "refresh":
		cfg.beginRefresh()
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: map[string]any{"started": true}})
	case "uninstall":
		// The plugin is being removed from the vault: sign out.
		if err := cfg.removeDoctlConfig(); err != nil {
			return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: &rpcError{Code: codeInternalError, Message: err.Error()}})
		}
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: map[string]any{"signedOut": true}})
	case "signOut":
		cfg.beginSignOut()
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: map[string]any{"started": true}})
	default:
		return marshalRPC(rpcResponse{
			JSONRPC: jsonrpcVersion,
			ID:      req.ID,
			Error:   &rpcError{Code: codeMethodNotFound, Message: "method not found"},
		})
	}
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
