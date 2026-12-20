package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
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
	codeInternal       = -32603
	maxControlLine     = 1 << 20
)

type config struct {
	Vault         string
	ControlSocket string
	SSHSocket     string
	DataDir       string
	Now           func() time.Time
	keys          *keyStore
	notes         *noteBus
}

type noteBus struct {
	mu   sync.Mutex
	note *controlConn
}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		SSHSocket:     strings.TrimSpace(getenv("CV_CHANNEL_SSH_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		Now:           time.Now,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.SSHSocket == "" {
		return config{}, errors.New("CV_CHANNEL_SSH_SOCKET is empty")
	}
	if cfg.DataDir == "" {
		return config{}, errors.New("CV_DATA_DIR is empty")
	}
	return cfg, nil
}

func serve(ctx context.Context, cfg config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	dir := cfg.DataDir
	if dir == "" {
		return errors.New("CV_DATA_DIR is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	keys, err := openKeys(dir)
	if err != nil {
		return err
	}
	cfg.keys = keys
	if cfg.notes == nil {
		cfg.notes = &noteBus{}
	}

	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := removeStaleSocket(cfg.SSHSocket); err != nil {
		return fmt.Errorf("ssh socket: %w", err)
	}
	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

	sshLn, err := net.Listen("unix", cfg.SSHSocket)
	if err != nil {
		return fmt.Errorf("listen ssh: %w", err)
	}
	defer sshLn.Close()
	defer os.Remove(cfg.SSHSocket)

	errc := make(chan error, 2)
	go func() { errc <- serveControl(ctx, control, &cfg) }()
	go func() { errc <- serveSSHListen(ctx, sshLn, keys) }()

	select {
	case <-ctx.Done():
		_ = control.Close()
		_ = sshLn.Close()
		<-errc
		<-errc
		return nil
	case err := <-errc:
		_ = control.Close()
		_ = sshLn.Close()
		<-errc
		if err != nil {
			return err
		}
		return errors.New("server stopped")
	}
}

func serveSSHListen(ctx context.Context, ln net.Listener, keys *keyStore) error {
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
			return fmt.Errorf("ssh accept: %w", err)
		}
		go serveSSH(conn, keys)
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
	cfg.setNote(out)
	defer cfg.clearNote(out)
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
		if isMakeKey(line) {
			go finishMakeKey(cfg, line)
		}
	}
}

func (cfg *config) setNote(out *controlConn) {
	if cfg.notes == nil {
		cfg.notes = &noteBus{}
	}
	cfg.notes.mu.Lock()
	cfg.notes.note = out
	cfg.notes.mu.Unlock()
}

func (cfg *config) clearNote(out *controlConn) {
	if cfg.notes == nil {
		return
	}
	cfg.notes.mu.Lock()
	if cfg.notes.note == out {
		cfg.notes.note = nil
	}
	cfg.notes.mu.Unlock()
}

func (cfg *config) notify(method string, params any) {
	if cfg.notes == nil {
		return
	}
	cfg.notes.mu.Lock()
	out := cfg.notes.note
	cfg.notes.mu.Unlock()
	if out == nil {
		return
	}
	note, err := json.Marshal(map[string]any{
		"jsonrpc": jsonrpcVersion,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return
	}
	_ = out.write(note)
}

func isMakeKey(line []byte) bool {
	var req rpcRequest
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(line))), &req); err != nil {
		return false
	}
	return req.Method == "makeKey" && len(req.ID) > 0
}

func finishMakeKey(cfg *config, line []byte) {
	var req rpcRequest
	if err := json.Unmarshal([]byte(strings.TrimSpace(string(line))), &req); err != nil {
		cfg.notify("makeKeyDone", map[string]any{"ok": false, "error": "invalid request"})
		return
	}
	var params struct {
		Name string `json:"name"`
	}
	if len(req.Params) > 0 && string(req.Params) != "null" {
		if err := json.Unmarshal(req.Params, &params); err != nil {
			cfg.notify("makeKeyDone", map[string]any{"ok": false, "error": "invalid params"})
			return
		}
	}
	k, err := cfg.keys.make(params.Name, cfg.Vault, cfg.Now())
	if err != nil {
		cfg.notify("makeKeyDone", map[string]any{"ok": false, "error": err.Error()})
		return
	}
	cfg.notify("makeKeyDone", map[string]any{"ok": true, "key": k})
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
	line = []byte(strings.TrimSpace(string(line)))
	if len(line) == 0 {
		return nil
	}
	var req rpcRequest
	if err := json.Unmarshal(line, &req); err != nil {
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: json.RawMessage("null"), Error: &rpcError{Code: codeParseError, Message: "parse error"}})
	}
	if req.JSONRPC != jsonrpcVersion || req.Method == "" {
		id := req.ID
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		if len(req.ID) == 0 {
			return nil
		}
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: id, Error: &rpcError{Code: codeInvalidRequest, Message: "invalid request"}})
	}
	if len(req.ID) == 0 {
		return nil
	}
	result, rpcErr := dispatch(req, cfg)
	if rpcErr != nil {
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: rpcErr})
	}
	return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result})
}

func dispatch(req rpcRequest, cfg *config) (any, *rpcError) {
	switch req.Method {
	case "ping":
		return map[string]any{"pong": true, "vault": cfg.Vault, "time": cfg.Now().UTC().Format(time.RFC3339)}, nil
	case "listKeys":
		sign, _ := cfg.keys.signing()
		return map[string]any{"keys": cfg.keys.list(), "signing": sign}, nil
	case "makeKey":
		var params struct {
			Name string `json:"name"`
		}
		if len(req.Params) > 0 && string(req.Params) != "null" {
			if err := json.Unmarshal(req.Params, &params); err != nil {
				return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
			}
		}
		if len(strings.TrimSpace(params.Name)) > 64 {
			return nil, &rpcError{Code: codeInvalidParams, Message: "key name is too long"}
		}
		return map[string]any{"started": true}, nil
	case "deleteKey":
		var params struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.ID == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
		}
		if err := cfg.keys.delete(params.ID); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		return map[string]any{"ok": true}, nil
	case "useKey":
		var params struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.ID == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
		}
		if err := cfg.keys.use(params.ID); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		sign, _ := cfg.keys.signing()
		return map[string]any{"key": sign}, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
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
	return os.Remove(path)
}

func ed25519Sign(priv ed25519.PrivateKey, data []byte) []byte {
	return ed25519.Sign(priv, data)
}

func decodeB64(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

func splitFields(s string) []string {
	return strings.Fields(s)
}
