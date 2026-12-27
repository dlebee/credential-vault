package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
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

var tokenPattern = regexp.MustCompile(`gh[opusr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`)

// config is the daemon's runtime settings.
type config struct {
	Vault         string
	ControlSocket string
	// APISocket is the in-vault end of the api channel (gh on the Mac).
	// Empty serves no proxy.
	APISocket    string
	ConfigDir    string
	GHBin        string
	GitHubOrigin string
	HTTPSProxy   string
	SSLCertFile  string
	PollWait     time.Duration
	Runner       Runner
	HTTP         *http.Client
	Now          func() time.Time
	Sleep        func(context.Context, time.Duration) error
}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		APISocket:     strings.TrimSpace(getenv("CV_CHANNEL_API_SOCKET")),
		ConfigDir:     strings.TrimSpace(getenv("GH_CONFIG_DIR")),
		GHBin:         strings.TrimSpace(getenv("CV_GH_BIN")),
		GitHubOrigin:  strings.TrimSpace(getenv("CV_GITHUB_ORIGIN")),
		HTTPSProxy:    strings.TrimSpace(getenv("HTTPS_PROXY")),
		SSLCertFile:   strings.TrimSpace(getenv("SSL_CERT_FILE")),
		Now:           time.Now,
		Sleep:         sleepCtx,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.GitHubOrigin == "" {
		cfg.GitHubOrigin = "https://github.com"
	}
	if ms := strings.TrimSpace(getenv("CV_GH_POLL_MS")); ms != "" {
		n, err := parsePositiveInt(ms)
		if err != nil {
			return config{}, fmt.Errorf("CV_GH_POLL_MS: %w", err)
		}
		cfg.PollWait = time.Duration(n) * time.Millisecond
	}
	dir, err := resolveConfigDir(cfg.ConfigDir, strings.TrimSpace(getenv("HOME")))
	if err != nil {
		return config{}, err
	}
	cfg.ConfigDir = dir
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		return config{}, fmt.Errorf("gh config dir: %w", err)
	}
	bin, err := lookGH(getenv)
	if err != nil {
		return config{}, err
	}
	cfg.GHBin = bin
	cfg.Runner = execRunner{bin: bin, outputCap: defaultOutputCap}
	cfg.HTTP = githubClient(cfg)
	return cfg, nil
}

// resolveConfigDir picks where gh stores hosts.yml. An explicit GH_CONFIG_DIR
// wins (development only). Otherwise it is gh's own default, ~/.config/gh:
// the vault has one home, so the shell and every plugin share the login.
// Removing the plugin signs out through its uninstall call.
func resolveConfigDir(explicit, home string) (string, error) {
	if explicit != "" {
		return explicit, nil
	}
	if home == "" {
		return "", errors.New("gh config dir: HOME is empty")
	}
	if !filepath.IsAbs(home) {
		return "", fmt.Errorf("gh config dir: HOME %q is not absolute", home)
	}
	return filepath.Join(home, ".config", "gh"), nil
}

func parsePositiveInt(s string) (int, error) {
	n := 0
	if s == "" {
		return 0, errors.New("empty")
	}
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("not an integer")
		}
		n = n*10 + int(c-'0')
		if n > 60000 {
			return 0, fmt.Errorf("too large")
		}
	}
	if n <= 0 {
		return 0, fmt.Errorf("must be positive")
	}
	return n, nil
}

type daemon struct {
	cfg   config
	login loginSession
	// conns are the open control connections; notify writes to them.
	connMu sync.Mutex
	conns  map[*rpcConn]struct{}
	// apiTok caches the token the api proxy adds.
	apiTok apiToken
	// mac is the "gh in Terminal" switch, which the api proxy follows.
	mac *macSwitch
}

// rpcConn serializes writes: replies and notifications share it.
type rpcConn struct {
	mu   sync.Mutex
	conn net.Conn
}

func (c *rpcConn) writeLine(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(append(b, '\n'))
	return err
}

// notify tells every connected host that the daemon's state changed, so
// the plugin's page redraws without a Refresh.
func (d *daemon) notify(method string) {
	note, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method, "params": map[string]any{}})
	if err != nil {
		return
	}
	d.connMu.Lock()
	list := make([]*rpcConn, 0, len(d.conns))
	for c := range d.conns {
		list = append(list, c)
	}
	d.connMu.Unlock()
	for _, c := range list {
		_ = c.writeLine(note)
	}
}

func serve(ctx context.Context, cfg config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Sleep == nil {
		cfg.Sleep = sleepCtx
	}
	if cfg.Runner == nil {
		return errors.New("runner is nil")
	}
	if cfg.HTTP == nil {
		cfg.HTTP = githubClient(cfg)
	}
	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	ln, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer ln.Close()
	defer os.Remove(cfg.ControlSocket)

	d := &daemon{cfg: cfg, mac: newMacSwitch(cfg.ControlSocket)}
	d.login.changed = func() {
		d.apiTok.forget()
		d.notify("loginChanged")
	}
	d.login.set(LoginState{State: loginIdle})

	errc := make(chan error, 2)
	go func() { errc <- serveRPC(ctx, ln, d) }()
	if cfg.APISocket != "" {
		if err := removeStaleSocket(cfg.APISocket); err != nil {
			return fmt.Errorf("api socket: %w", err)
		}
		aln, err := net.Listen("unix", cfg.APISocket)
		if err != nil {
			return fmt.Errorf("listen api: %w", err)
		}
		defer aln.Close()
		defer os.Remove(cfg.APISocket)
		// The proxy ending does not stop the daemon: its errors are its own.
		go func() { _ = serveAPI(ctx, aln, d) }()
	}

	select {
	case <-ctx.Done():
		cancelLogin(&d.login)
		_ = ln.Close()
		<-errc
		return nil
	case err := <-errc:
		cancelLogin(&d.login)
		_ = ln.Close()
		if err != nil {
			return err
		}
		return errors.New("server stopped")
	}
}

func serveRPC(ctx context.Context, ln net.Listener, d *daemon) error {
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
			return fmt.Errorf("accept: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveRPCConn(ctx, conn, d)
		}()
	}
}

func serveRPCConn(ctx context.Context, conn net.Conn, d *daemon) {
	defer conn.Close()
	rc := &rpcConn{conn: conn}
	d.connMu.Lock()
	if d.conns == nil {
		d.conns = map[*rpcConn]struct{}{}
	}
	d.conns[rc] = struct{}{}
	d.connMu.Unlock()
	defer func() {
		d.connMu.Lock()
		delete(d.conns, rc)
		d.connMu.Unlock()
	}()
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		reply := d.handleRPC(ctx, in.Bytes())
		if reply == nil {
			continue
		}
		if err := rc.writeLine(reply); err != nil {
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

func (d *daemon) handleRPC(ctx context.Context, line []byte) []byte {
	line = []byte(strings.TrimSpace(string(line)))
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

	result, rpcErr := d.dispatch(ctx, req)
	if rpcErr != nil {
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: rpcErr})
	}
	return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result})
}

func (d *daemon) dispatch(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case callGitHosts:
		return d.gitHosts(ctx), nil
	case callGitCredential:
		var p struct {
			Host string `json:"host"`
		}
		if err := decodeParams(req.Params, &p); err != nil || p.Host == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "host is required"}
		}
		c, err := d.gitCredential(ctx, p.Host)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		return c, nil
	case "status":
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		return st, nil
	case "login":
		st, err := startLogin(ctx, d.cfg, &d.login)
		if err != nil {
			return map[string]any{"login": st}, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		return map[string]any{"login": st}, nil
	case "macSwitch":
		var p struct {
			On *bool `json:"on"`
		}
		if err := decodeParams(req.Params, &p); err != nil || p.On == nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "on is required"}
		}
		if err := d.mac.set(*p.On); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return map[string]any{"on": *p.On}, nil
	case "loginCancel":
		cancelLogin(&d.login)
		return map[string]any{"ok": true}, nil
	case "switch":
		d.apiTok.forget()
		defer d.apiTok.forget() // a request may have read the old one while gh ran
		var p struct {
			User string `json:"user"`
			Host string `json:"host"`
		}
		if err := decodeParams(req.Params, &p); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
		}
		if err := switchAccount(ctx, d.cfg, p.User, p.Host); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		return st, nil
	case "uninstall":
		// The plugin is being removed from the vault: sign out of GitHub.
		cancelLogin(&d.login)
		defer d.apiTok.forget()
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		// Through gh itself, one account at a time, so its own files are
		// cleaned the way it keeps them.
		for _, acc := range st.Accounts {
			if err := logoutAccount(ctx, d.cfg, acc.Login, acc.Host); err != nil {
				return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
			}
		}
		return map[string]any{"signedOut": true}, nil
	case "logout":
		d.apiTok.forget()
		defer d.apiTok.forget() // as for switch
		var p struct {
			User string `json:"user"`
			Host string `json:"host"`
		}
		if len(req.Params) > 0 {
			if err := decodeParams(req.Params, &p); err != nil {
				return nil, &rpcError{Code: codeInvalidParams, Message: err.Error()}
			}
		}
		if err := logoutAccount(ctx, d.cfg, p.User, p.Host); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: redact(err.Error())}
		}
		return st, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

// Status is the tab's view of gh, with no token material.
type Status struct {
	SignedIn bool       `json:"signedIn"`
	Active   string     `json:"active,omitempty"`
	Accounts []Account  `json:"accounts"`
	Login    LoginState `json:"login"`
}

func (d *daemon) status(ctx context.Context) (Status, error) {
	accounts, err := listAccounts(ctx, d.cfg)
	if err != nil {
		return Status{}, err
	}
	if accounts == nil {
		accounts = []Account{}
	}
	st := Status{
		Accounts: accounts,
		Login:    d.login.snapshot(),
	}
	for _, a := range accounts {
		if a.Active {
			st.SignedIn = true
			st.Active = a.Login
			break
		}
	}
	if !st.SignedIn && len(accounts) > 0 {
		st.SignedIn = true
		st.Active = accounts[0].Login
	}
	if st.SignedIn && (st.Login.State == loginWaiting || st.Login.State == loginStarting) {
		// Keep showing the code until the poller finishes writing gh's config.
	}
	if st.SignedIn && st.Login.State == loginIdle {
		st.Login = LoginState{State: loginIdle}
	}
	return st, nil
}

func decodeParams(raw json.RawMessage, dest any) error {
	if len(raw) == 0 || string(raw) == "null" {
		return errors.New("params required")
	}
	if err := json.Unmarshal(raw, dest); err != nil {
		return fmt.Errorf("params: %w", err)
	}
	return nil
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
