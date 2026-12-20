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
	codeInvalidParams  = -32602
	codeInternalError  = -32603
	maxControlLine     = 1 << 20
	maxSecret          = 64 << 10
)

// config is the daemon's runtime settings, taken from the environment.
type config struct {
	Vault         string
	ControlSocket string
	SecretSocket  string
	StateDir      string
	Runner        Runner
	Getenv        func(string) string
	Now           func() time.Time
	mu            sync.Mutex
}

func configFromEnv(getenv func(string) string) (*config, error) {
	if getenv == nil {
		getenv = os.Getenv
	}
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		SecretSocket:  strings.TrimSpace(getenv("CV_CHANNEL_SECRET_SOCKET")),
		Getenv:        getenv,
		Now:           time.Now,
	}
	if cfg.Vault == "" {
		return nil, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return nil, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.SecretSocket == "" {
		return nil, errors.New("CV_CHANNEL_SECRET_SOCKET is empty")
	}
	// The vault's one home: linode-cli keeps its login in its usual
	// ~/.config/linode-cli there, shared by the shell and Kubernetes, and
	// on the encrypted disk, so it survives a lock.
	if home := strings.TrimSpace(getenv("HOME")); home != "" && filepath.IsAbs(home) {
		cfg.StateDir = home
	} else {
		cfg.StateDir = filepath.Join(filepath.Dir(cfg.ControlSocket), "state")
	}
	cfg.Runner = execRunner{bin: lookCLI(getenv)}
	return &cfg, nil
}

// serve listens on the control and secret sockets until ctx is cancelled.
func serve(ctx context.Context, cfg *config) error {
	if cfg == nil {
		return errors.New("nil config")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Getenv == nil {
		cfg.Getenv = os.Getenv
	}
	if cfg.Runner == nil {
		cfg.Runner = execRunner{bin: lookCLI(cfg.Getenv)}
	}
	if cfg.StateDir == "" {
		cfg.StateDir = filepath.Join(filepath.Dir(cfg.ControlSocket), "state")
	}
	if err := os.MkdirAll(cfg.StateDir, 0o700); err != nil {
		return fmt.Errorf("state dir: %w", err)
	}
	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := removeStaleSocket(cfg.SecretSocket); err != nil {
		return fmt.Errorf("secret socket: %w", err)
	}

	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

	secretLn, err := net.Listen("unix", cfg.SecretSocket)
	if err != nil {
		return fmt.Errorf("listen secret: %w", err)
	}
	defer secretLn.Close()
	defer os.Remove(cfg.SecretSocket)

	errc := make(chan error, 2)
	go func() { errc <- serveControl(ctx, control, cfg) }()
	go func() { errc <- serveSecret(ctx, secretLn, cfg) }()

	select {
	case <-ctx.Done():
		_ = control.Close()
		_ = secretLn.Close()
		for i := 0; i < 2; i++ {
			<-errc
		}
		return nil
	case err := <-errc:
		_ = control.Close()
		_ = secretLn.Close()
		<-errc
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
		go handleSecret(ctx, conn, cfg)
	}
}

func handleSecret(ctx context.Context, conn net.Conn, cfg *config) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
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
		wipe(body)
		return
	}
	token := bytesTrimSpace(body)
	cfg.mu.Lock()
	err := cfg.applyToken(ctx, token)
	cfg.mu.Unlock()
	wipe(body)
	wipe(token)
	if err != nil {
		return
	}
	_, _ = io.WriteString(conn, "ok\n")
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
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		reply := handleRPC(ctx, in.Bytes(), cfg)
		if reply == nil {
			continue
		}
		if _, err := conn.Write(append(reply, '\n')); err != nil {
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
	case "status", "refresh":
		cfg.mu.Lock()
		st := cfg.collectStatus(ctx)
		cfg.mu.Unlock()
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: st})
	case "uninstall", "signOut":
		cfg.mu.Lock()
		err := removeConfig(cfg.StateDir)
		st := cfg.collectStatus(ctx)
		cfg.mu.Unlock()
		if err != nil {
			return marshalRPC(rpcResponse{
				JSONRPC: jsonrpcVersion,
				ID:      req.ID,
				Error:   &rpcError{Code: codeInternalError, Message: err.Error()},
			})
		}
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: st})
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
