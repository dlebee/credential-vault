package main

import (
	"bufio"
	"context"
	"crypto/subtle"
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
	jsonrpcVersion     = "2.0"
	codeParseError     = -32700
	codeInvalidRequest = -32600
	codeMethodNotFound = -32601
	codeInvalidParams  = -32602
	codeInternal       = -32603
	maxControlLine     = 1 << 20
	maxSecretBytes     = 64 << 10
)

// config is the daemon's runtime settings.
type config struct {
	Vault         string
	ControlSocket string
	GitSocket     string
	SecretSocket  string
	DataDir       string
	Integration   string
	Runner        Runner
	Now           func() time.Time
	store         *store
	client        *http.Client
	providers     *providers
	integ         integrator // tests set a stand-in; else the socket
	notes         *notifier
	// WatchEvery is how often the provider list is checked; 0 means 10 s.
	WatchEvery time.Duration
}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		GitSocket:     strings.TrimSpace(getenv("CV_CHANNEL_GIT_SOCKET")),
		SecretSocket:  strings.TrimSpace(getenv("CV_CHANNEL_SECRET_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		Integration:   strings.TrimSpace(getenv("CV_INTEGRATION_SOCKET")),
		Runner:        ExecRunner{},
		Now:           time.Now,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.GitSocket == "" {
		return config{}, errors.New("CV_CHANNEL_GIT_SOCKET is empty")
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
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{}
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
	st, err := openStore(dir)
	if err != nil {
		return err
	}
	cfg.store = st
	cfg.client = upstreamClient()
	if cfg.integ == nil && cfg.Integration != "" {
		cfg.integ = socketIntegrator{path: cfg.Integration}
	}
	cfg.providers = newProviders(cfg.integ, cfg.Now)
	cfg.notes = &notifier{}
	go watchProviders(ctx, &cfg)

	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := removeStaleSocket(cfg.GitSocket); err != nil {
		return fmt.Errorf("git socket: %w", err)
	}

	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

	gitLn, err := net.Listen("unix", cfg.GitSocket)
	if err != nil {
		return fmt.Errorf("listen git: %w", err)
	}
	defer gitLn.Close()
	defer os.Remove(cfg.GitSocket)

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
		Handler:           gitHandler(&cfg),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
	}

	n := 2
	if secretLn != nil {
		n++
	}
	errc := make(chan error, n)
	go func() {
		err := httpSrv.Serve(gitLn)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errc <- fmt.Errorf("git: %w", err)
			return
		}
		errc <- nil
	}()
	go func() { errc <- serveControl(ctx, control, &cfg) }()
	if secretLn != nil {
		go func() { errc <- serveSecret(ctx, secretLn, &cfg) }()
	}

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = control.Close()
		_ = gitLn.Close()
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
		_ = gitLn.Close()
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
		go handleSecret(conn, cfg)
	}
}

func handleSecret(conn net.Conn, cfg *config) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxSecretBytes {
		_, _ = io.WriteString(conn, "err\n")
		return
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(conn, body); err != nil {
		return
	}
	hostID := cfg.store.takePending()
	if err := cfg.store.pasteToken(hostID, string(body)); err != nil {
		_, _ = io.WriteString(conn, "err\n")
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
			serveControlConn(conn, cfg)
		}()
	}
}

func serveControlConn(conn net.Conn, cfg *config) {
	defer conn.Close()
	w := cfg.notes.add(conn)
	defer cfg.notes.remove(w)
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		reply := handleRPC(in.Bytes(), cfg)
		if reply == nil {
			continue
		}
		if err := w.write(reply); err != nil {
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
	case "status":
		var params struct {
			Fresh bool `json:"fresh"`
		}
		_ = decodeParams(req.Params, &params)
		if params.Fresh {
			cfg.providers.forget("")
		}
		return statusResult(cfg), nil
	case "setHosts":
		var params struct {
			Hosts []string `json:"hosts"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		hosts := mergeHosts(cfg.store.hostsCopy(), defaultHosts(params.Hosts))
		if err := cfg.store.setHosts(hosts); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return statusResult(cfg), nil
	case "listHosts":
		var params struct {
			Fresh bool `json:"fresh"`
		}
		_ = decodeParams(req.Params, &params)
		if params.Fresh {
			cfg.providers.forget("")
		}
		ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
		defer cancel()
		return map[string]any{"hosts": publicHostsVia(ctx, effectiveHosts(ctx, cfg), cfg)}, nil
	case "addHost":
		var params struct {
			Pattern string `json:"pattern"`
			Token   string `json:"token"`
			Push    string `json:"push"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		h, err := hostFromPattern(params.Pattern)
		if err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		if params.Token != "" {
			src, ok := tokenSource(params.Token)
			if !ok {
				return nil, &rpcError{Code: codeInvalidParams, Message: "unknown token source"}
			}
			h.Token = src
		}
		if params.Push != "" {
			if params.Push != pushDenied && params.Push != pushAllow {
				return nil, &rpcError{Code: codeInvalidParams, Message: "push must be allowed or denied"}
			}
			h.Push = params.Push
		}
		hosts, _ := cfg.store.snapshot()
		for _, old := range hosts {
			if old.ID == h.ID {
				return nil, &rpcError{Code: codeInvalidParams, Message: "host already exists"}
			}
		}
		hosts = append(hosts, h)
		if err := cfg.store.setHosts(hosts); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return map[string]any{"host": publicHost(h, cfg.store)}, nil
	case "saveHost":
		var params struct {
			ID    string `json:"id"`
			Token string `json:"token"`
			Push  string `json:"push"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		hosts, _ := cfg.store.snapshot()
		found := false
		for i, h := range hosts {
			if h.ID != params.ID {
				continue
			}
			found = true
			if params.Token != "" {
				src, ok := tokenSource(params.Token)
				if !ok {
					return nil, &rpcError{Code: codeInvalidParams, Message: "unknown token source"}
				}
				hosts[i].Token = src
			}
			if params.Push != "" {
				if params.Push != pushDenied && params.Push != pushAllow {
					return nil, &rpcError{Code: codeInvalidParams, Message: "push must be allowed or denied"}
				}
				hosts[i].Push = params.Push
			}
		}
		if !found {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown host"}
		}
		if err := cfg.store.setHosts(hosts); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return statusResult(cfg), nil
	case "setHostOn":
		var params struct {
			ID string `json:"id"`
			On *bool  `json:"on"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		if params.On == nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "on is required"}
		}
		hosts, _ := cfg.store.snapshot()
		found := false
		for i := range hosts {
			if hosts[i].ID == params.ID {
				hosts[i].Off = !*params.On
				found = true
			}
		}
		if !found {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown host"}
		}
		if err := cfg.store.setHosts(hosts); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return statusResult(cfg), nil
	case "sources":
		stored, _ := cfg.store.snapshot()
		ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
		defer cancel()
		return map[string]any{"sources": cfg.providers.sources(ctx, stored)}, nil
	case "addSource":
		// The whole provider: every host it signs in to becomes a Git host
		// (push denied). plugin.wasm asks the vault for the addresses first.
		var params struct {
			Plugin string `json:"plugin"`
			Push   string `json:"push"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		if params.Push != "" && params.Push != pushDenied && params.Push != pushAllow {
			return nil, &rpcError{Code: codeInvalidParams, Message: "push must be allowed or denied"}
		}
		stored, _ := cfg.store.snapshot()
		ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
		defer cancel()
		add := cfg.providers.hostEntries(ctx, stored, params.Plugin)
		for i := range add {
			if params.Push != "" {
				add[i].Push = params.Push
			}
		}
		if params.Plugin == "" || len(add) == 0 {
			return nil, &rpcError{Code: codeInvalidParams, Message: "no new hosts from " + params.Plugin}
		}
		if err := cfg.store.setHosts(append(stored, add...)); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return statusResult(cfg), nil
	case "removeHost":
		var params struct {
			ID string `json:"id"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		found, err := cfg.store.removeHost(params.ID)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		if !found {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown host"}
		}
		// Nothing kept for the removed host is reused: cached sign-in
		// answers go too.
		cfg.providers.forget("")
		return statusResult(cfg), nil
	case "prepareSecret":
		var params struct {
			ID string `json:"id"`
		}
		if err := decodeParams(req.Params, &params); err != nil {
			return nil, err
		}
		ok := false
		for _, h := range effectiveHosts(context.Background(), cfg) {
			if h.ID == params.ID {
				ok = true
				break
			}
		}
		if !ok {
			return nil, &rpcError{Code: codeInvalidParams, Message: "unknown host"}
		}
		cfg.store.setPending(params.ID)
		return map[string]any{"ok": true}, nil
	case "gitVersion":
		ver, err := gitVersion(cfg)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return map[string]any{"version": ver}, nil
	case "export":
		_, local := cfg.store.snapshot()
		return map[string]any{
			"localToken": local,
			"hosts":      publicHosts(effectiveHosts(context.Background(), cfg), cfg.store),
		}, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

func statusResult(cfg *config) map[string]any {
	_, local := cfg.store.snapshot()
	ver, _ := gitVersion(cfg)
	ctx, cancel := context.WithTimeout(context.Background(), askTimeout)
	defer cancel()
	hosts := effectiveHosts(ctx, cfg)
	return map[string]any{
		"vault":      cfg.Vault,
		"localToken": local,
		"hosts":      publicHostsVia(ctx, hosts, cfg),
		"gitVersion": ver,
	}
}

type publicHostView struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Patterns []string `json:"patterns"`
	Token    string   `json:"token"`
	Push     string   `json:"push"`
	HasPaste bool     `json:"hasPaste"`
	// PasteAgain: the stored token could not be tied to one host and was
	// deleted; the person sets it again.
	PasteAgain bool `json:"pasteAgain,omitempty"`
	Off        bool `json:"off,omitempty"`
	// Via and Account name the plugin that signs in to this host, if any.
	Via     string `json:"via,omitempty"`
	Account string `json:"account,omitempty"`
	// ViaPlugin is that plugin's id, for the vault's "provided by".
	ViaPlugin string `json:"viaPlugin,omitempty"`
	// URLs are that plugin's extra remote URL prefixes for this row.
	URLs []gitURL `json:"urls,omitempty"`
}

// publicHostsVia adds which plugin serves each host, for the Hosts tab.
func publicHostsVia(ctx context.Context, hosts []Host, cfg *config) []publicHostView {
	out := publicHosts(hosts, cfg.store)
	for i, h := range hosts {
		if h.Token == tokenPaste {
			continue
		}
		for _, p := range h.Patterns {
			if s, ok := cfg.providers.serving(ctx, sampleHost(p)); ok {
				out[i].Via, out[i].Account, out[i].ViaPlugin = s.Title, s.Account, s.Plugin
				out[i].URLs = cfg.providers.urlsFor(ctx, s.Plugin, h.Patterns)
				break
			}
		}
	}
	return out
}

// sampleHost turns *.example.com into a host the pattern covers.
func sampleHost(pattern string) string {
	if strings.HasPrefix(pattern, "*.") {
		return "a" + pattern[1:]
	}
	return pattern
}

func publicHosts(hosts []Host, st *store) []publicHostView {
	out := make([]publicHostView, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, publicHost(h, st))
	}
	return out
}

func publicHost(h Host, st *store) publicHostView {
	return publicHostView{
		ID:         h.ID,
		Name:       h.Name,
		Patterns:   append([]string(nil), h.Patterns...),
		Token:      h.Token,
		Push:       h.Push,
		HasPaste:   st.hasPaste(h),
		PasteAgain: st.pasteAgain(h.ID),
		Off:        h.Off,
	}
}

func (s *store) hostsCopy() []Host {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Host(nil), s.hosts...)
}

func decodeParams(raw json.RawMessage, dst any) *rpcError {
	if len(raw) == 0 || string(raw) == "null" {
		return nil
	}
	if err := json.Unmarshal(raw, dst); err != nil {
		return &rpcError{Code: codeInvalidParams, Message: "invalid params"}
	}
	return nil
}

func gitVersion(cfg *config) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	stdout, _, err := cfg.Runner.Run(ctx, "git", []string{"--version"}, nil, nil)
	if err != nil {
		return "", fmt.Errorf("git version: %w", err)
	}
	line := strings.TrimSpace(string(stdout))
	line = strings.TrimPrefix(line, "git version ")
	if line == "" {
		return "", errors.New("git version: empty output")
	}
	return line, nil
}

func localTokenOK(got, want string) bool {
	if want == "" {
		return false
	}
	if len(got) != len(want) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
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
