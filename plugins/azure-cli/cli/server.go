package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	codeInternal       = -32603
	maxControlLine     = 1 << 20
)

// config is the daemon's runtime settings, taken from the environment.
type config struct {
	Vault         string
	ControlSocket string
	// AZSocket is the in-vault end of the az channel (az on the Mac).
	// Empty serves no proxy.
	AZSocket string
	// DataDir is the daemon's own folder in the vault.
	DataDir      string
	ConfigDir    string
	ToolsDir     string
	PluginsDir   string
	AZBin        string
	KubeloginBin string
	HTTPSProxy   string
	SSLCertFile  string
	Runner       Runner
	CodeWait     time.Duration
	Poll         time.Duration
	Now          func() time.Time
}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		AZSocket:      strings.TrimSpace(getenv("CV_CHANNEL_AZ_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		ConfigDir:     strings.TrimSpace(getenv("AZURE_CONFIG_DIR")),
		ToolsDir:      strings.TrimSpace(getenv("CV_TOOLS_DIR")),
		PluginsDir:    strings.TrimSpace(getenv("CV_PLUGINS_DIR")),
		AZBin:         strings.TrimSpace(getenv("CV_AZ_BIN")),
		KubeloginBin:  strings.TrimSpace(getenv("CV_KUBELOGIN_BIN")),
		HTTPSProxy:    strings.TrimSpace(getenv("HTTPS_PROXY")),
		SSLCertFile:   strings.TrimSpace(getenv("SSL_CERT_FILE")),
		Now:           time.Now,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.ConfigDir == "" {
		cfg.ConfigDir = defaultConfigDir(cfg.Vault, cfg.ControlSocket)
	}
	if cfg.PluginsDir == "" {
		cfg.PluginsDir = "/root/.cv/plugins"
	}
	if cfg.ToolsDir == "" {
		cfg.ToolsDir = "/usr/local/lib/cv/tools"
	}
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{Timeout: defaultTimeout, MaxOutput: defaultMaxOutput}
	}
	return cfg, nil
}

func defaultConfigDir(vault, controlSocket string) string {
	// az's own default, ~/.azure: the vault has one home, shared by the
	// daemon, Kubernetes, the shell and anything else that runs az.
	if home := strings.TrimSpace(os.Getenv("HOME")); home != "" && filepath.IsAbs(home) {
		dir := filepath.Join(home, ".azure")
		if err := os.MkdirAll(dir, 0o700); err == nil {
			return dir
		}
	}
	preferred := "/root/.cv/plugins/azure-cli"
	if err := os.MkdirAll(preferred, 0o700); err == nil {
		return preferred
	}
	if controlSocket != "" {
		return filepath.Join(filepath.Dir(controlSocket), "azure-config")
	}
	if vault == "" {
		vault = "vault"
	}
	return filepath.Join(os.TempDir(), "cv-azure-cli-"+vault)
}

type daemon struct {
	cfg   config
	az    *azClient
	mu    sync.Mutex
	login *loginWait
	// cached is the last full status and when it was read (see statusTTL).
	cached     *Status
	cachedAt   time.Time
	refreshing bool
	// versions are read once per daemon run.
	azVer, kubeVer string
	versionsAsked  bool
	// conns are the open control connections. A notification written to
	// them reaches the plugin's page, which redraws without a Refresh.
	connMu sync.Mutex
	conns  map[*controlConn]struct{}
	// orgs are the Azure DevOps organizations of the signed-in account,
	// for Git's URL rules, and when they were read.
	orgsMu sync.Mutex
	orgs   []string
	orgsAt time.Time
	orgsOf string
	// mac serves az on the Mac.
	mac macState
}

// controlConn serializes writes: replies and notifications share it.
type controlConn struct {
	mu   sync.Mutex
	conn net.Conn
}

func (c *controlConn) writeLine(b []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	_, err := c.conn.Write(append(b, '\n'))
	return err
}

// notify tells every connected host that the daemon's state changed.
func (d *daemon) notify(method string) {
	note, err := json.Marshal(map[string]any{"jsonrpc": jsonrpcVersion, "method": method, "params": map[string]any{}})
	if err != nil {
		return
	}
	d.connMu.Lock()
	list := make([]*controlConn, 0, len(d.conns))
	for c := range d.conns {
		list = append(list, c)
	}
	d.connMu.Unlock()
	for _, c := range list {
		_ = c.writeLine(note)
	}
}

func newDaemon(cfg config) *daemon {
	if cfg.Runner == nil {
		cfg.Runner = ExecRunner{Timeout: defaultTimeout, MaxOutput: defaultMaxOutput}
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	d := &daemon{cfg: cfg, az: newAZClient(cfg)}
	d.loadStatus()
	return d
}

// serve listens on the control socket until ctx is cancelled.
func serve(ctx context.Context, cfg config) error {
	if err := os.MkdirAll(cfg.ConfigDir, 0o700); err != nil {
		return fmt.Errorf("config dir: %w", err)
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

	d := newDaemon(cfg)
	if cfg.AZSocket != "" {
		if err := removeStaleSocket(cfg.AZSocket); err != nil {
			return fmt.Errorf("az socket: %w", err)
		}
		aln, err := net.Listen("unix", cfg.AZSocket)
		if err != nil {
			return fmt.Errorf("listen az: %w", err)
		}
		defer aln.Close()
		defer os.Remove(cfg.AZSocket)
		go func() {
			if err := serveMac(ctx, aln, d); err != nil {
				fmt.Fprintf(os.Stderr, "cli: az on the Mac: %v\n", err)
				_ = aln.Close()
			}
		}()
	}
	errc := make(chan error, 1)
	go func() {
		errc <- serveControl(ctx, control, d)
	}()

	select {
	case <-ctx.Done():
		d.stopLogin()
		_ = control.Close()
		<-errc
		return nil
	case err := <-errc:
		d.stopLogin()
		if err != nil {
			return err
		}
		return errors.New("server stopped")
	}
}

func serveControl(ctx context.Context, ln net.Listener, d *daemon) error {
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
			serveControlConn(conn, d)
		}()
	}
}

func serveControlConn(conn net.Conn, d *daemon) {
	defer conn.Close()
	cc := &controlConn{conn: conn}
	d.connMu.Lock()
	if d.conns == nil {
		d.conns = map[*controlConn]struct{}{}
	}
	d.conns[cc] = struct{}{}
	d.connMu.Unlock()
	defer func() {
		d.connMu.Lock()
		delete(d.conns, cc)
		d.connMu.Unlock()
	}()
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	var wg sync.WaitGroup
	defer wg.Wait()
	for in.Scan() {
		// A cluster sign-in runs kubelogin and az, which takes seconds, and
		// the Kubernetes plugin asks for several clusters at once: each is
		// answered on its own, so one does not hold up the next call.
		if methodOf(in.Bytes()) == callKubeCredential {
			line := append([]byte(nil), in.Bytes()...)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if reply := d.handleRPC(line); reply != nil {
					_ = cc.writeLine(reply)
				}
			}()
			continue
		}
		reply := d.handleRPC(in.Bytes())
		if reply == nil {
			continue
		}
		if err := cc.writeLine(reply); err != nil {
			return
		}
	}
}

// methodOf is the method of one request line, or "" when it has none.
func methodOf(line []byte) string {
	// Most lines cannot be the call: skip the parse for them.
	if !bytes.Contains(line, []byte(callKubeCredential)) {
		return ""
	}
	var head struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(line, &head) != nil {
		return ""
	}
	return head.Method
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

func (d *daemon) handleRPC(line []byte) []byte {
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

	ctx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	defer cancel()

	result, rpcErr := d.dispatch(ctx, req)
	if rpcErr != nil {
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: rpcErr})
	}
	return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result})
}

func (d *daemon) dispatch(ctx context.Context, req rpcRequest) (any, *rpcError) {
	switch req.Method {
	case "status":
		var p struct {
			Fresh bool `json:"fresh"`
		}
		_ = json.Unmarshal(req.Params, &p)
		if p.Fresh {
			d.forget()
		}
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return st, nil
	case "login":
		st, err := d.startLogin(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return st, nil
	case "macSetup":
		var p struct {
			On bool `json:"on"`
		}
		if err := json.Unmarshal(req.Params, &p); err != nil {
			return nil, &rpcError{Code: codeInvalidParams, Message: "on is required"}
		}
		d.mac.on.Store(p.On)
		if !p.On {
			if err := d.endMacPlaceholders(); err != nil {
				return nil, &rpcError{Code: codeInternal, Message: err.Error()}
			}
			return macFiles{}, nil
		}
		files, err := d.macSetup()
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return files, nil
	case callGitHosts:
		return d.gitHosts(ctx), nil
	case callGitCredential:
		var params struct {
			Host string `json:"host"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Host == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "host is required"}
		}
		c, err := d.gitCredential(ctx, params.Host)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return c, nil
	case callClusterList:
		list, err := d.clusterList(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return list, nil
	case callKubeconfig:
		var params struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.ID == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "id is required"}
		}
		kc, err := d.kubeconfig(ctx, params.ID)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return kc, nil
	case callKubeCredential:
		var params kubeCredentialParams
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Exec.Command == "" || params.Server == "" {
			return nil, &rpcError{Code: codeInvalidParams, Message: "server and exec are required"}
		}
		return d.kubeCredential(ctx, params), nil
	case "uninstall":
		// The plugin is being removed from the vault: sign out of Azure,
		// with every account.
		if err := d.endSignIn(ctx, d.az.logoutAll); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return map[string]any{"signedOut": true}, nil
	case "logout":
		if err := d.endSignIn(ctx, d.az.logout); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		st, err := d.status(ctx)
		if err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return st, nil
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

// Status is the snapshot plugin.wasm draws.
type Status struct {
	State               string         `json:"state"`
	Account             string         `json:"account,omitempty"`
	Tenant              string         `json:"tenant,omitempty"`
	Subscriptions       []Subscription `json:"subscriptions,omitempty"`
	AZVersion           string         `json:"azVersion,omitempty"`
	KubeloginVersion    string         `json:"kubeloginVersion,omitempty"`
	KubeloginInstalled  bool           `json:"kubeloginInstalled"`
	KubernetesInstalled bool           `json:"kubernetesInstalled"`
	DeviceURL           string         `json:"deviceURL,omitempty"`
	DeviceCode          string         `json:"deviceCode,omitempty"`
	DeviceMessage       string         `json:"deviceMessage,omitempty"`
	// While waiting: when the code expires, when az asks Microsoft next,
	// and how often (seconds), so the page can count down.
	ExpiresAt   string `json:"expiresAt,omitempty"`
	NextCheckAt string `json:"nextCheckAt,omitempty"`
	Every       int    `json:"every,omitempty"`
	Error       string `json:"error,omitempty"`
}

// statusTTL is how long a signed-in or signed-out answer is reused. Each
// az run starts Python, which takes seconds in the vault, so opening the
// tab must not run az every time. Sign-in, sign-out and Refresh clear it.
const statusTTL = 5 * time.Minute

// Microsoft's device flow: az asks every 5 seconds; a code lasts 15 minutes.
const (
	devicePoll     = 5 * time.Second
	deviceCodeLife = 15 * time.Minute
)

// forget drops the cached status, so the next one runs az again.
func (d *daemon) forget() {
	d.forgetMacTokens()
	d.mu.Lock()
	d.cached = nil
	// Tool versions too: an optional tool (kubelogin) may have been added
	// since they were asked.
	d.azVer, d.kubeVer, d.versionsAsked = "", "", false
	dir := d.cfg.ConfigDir
	d.mu.Unlock()
	if dir != "" {
		_ = os.Remove(filepath.Join(dir, "status.json"))
	}
}

// status answers at once from the last known state (kept in the vault, so
// it survives a lock) and refreshes it in the background when it is older
// than statusTTL; the page redraws when the refresh lands. Only the first
// status ever, or one during a sign-in, runs az while the caller waits.
// This is how the old app kept its sign-in card fast.
func (d *daemon) status(ctx context.Context) (Status, error) {
	d.mu.Lock()
	login := d.login
	cached := d.cached
	stale := cached != nil && time.Since(d.cachedAt) >= statusTTL
	start := stale && !d.refreshing
	if start {
		d.refreshing = true
	}
	d.mu.Unlock()
	if login == nil && cached != nil {
		if start {
			go d.refreshInBackground()
		}
		return *cached, nil
	}
	st, err := d.freshStatus(ctx, login)
	if err == nil && login == nil {
		d.keepStatus(st)
	}
	return st, err
}

func (d *daemon) refreshInBackground() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	st, err := d.freshStatus(ctx, nil)
	d.mu.Lock()
	d.refreshing = false
	busy := d.login != nil
	d.mu.Unlock()
	if err != nil || busy {
		return
	}
	d.mu.Lock()
	var before []byte
	if d.cached != nil {
		before, _ = json.Marshal(d.cached)
	}
	d.mu.Unlock()
	d.keepStatus(st)
	// Redraw the page only when something it shows changed.
	if after, _ := json.Marshal(st); string(after) != string(before) {
		d.notify("loginChanged")
	}
}

// keepStatus remembers st, in memory and in the vault.
func (d *daemon) keepStatus(st Status) {
	if st.State == "error" || st.State == "waiting" {
		return
	}
	d.mu.Lock()
	copySt := st
	d.cached = &copySt
	d.cachedAt = time.Now()
	dir := d.cfg.ConfigDir
	d.mu.Unlock()
	if raw, err := json.Marshal(st); err == nil && dir != "" {
		tmp := filepath.Join(dir, "status.json.tmp")
		if os.WriteFile(tmp, raw, 0o600) == nil {
			_ = os.Rename(tmp, filepath.Join(dir, "status.json"))
		}
	}
}

// loadStatus reads the last known status; it counts as stale, so the
// first look after an unlock shows it and refreshes.
func (d *daemon) loadStatus() {
	raw, err := os.ReadFile(filepath.Join(d.cfg.ConfigDir, "status.json"))
	if err != nil {
		return
	}
	var st Status
	if json.Unmarshal(raw, &st) != nil {
		return
	}
	d.cached = &st
	d.cachedAt = time.Time{}
}

func (d *daemon) freshStatus(ctx context.Context, login *loginWait) (Status, error) {

	st := Status{
		KubernetesInstalled: d.kubernetesInstalled(),
		AZVersion:           "",
	}
	// Versions do not change while the daemon runs (a tool update restarts
	// it): ask each once.
	d.mu.Lock()
	azVer, kubeVer, asked := d.azVer, d.kubeVer, d.versionsAsked
	d.mu.Unlock()
	if !asked {
		if ver, err := d.az.version(ctx); err == nil {
			azVer = ver
		}
		kubeVer = d.az.kubeloginVersion(ctx)
		if azVer != "" {
			d.mu.Lock()
			d.azVer, d.kubeVer, d.versionsAsked = azVer, kubeVer, true
			d.mu.Unlock()
		}
	}
	st.AZVersion = azVer
	if kubeVer != "" {
		st.KubeloginInstalled = true
		st.KubeloginVersion = kubeVer
	}

	if login != nil {
		// az polls Microsoft every 5 seconds itself, and a device code
		// lasts 15 minutes; both count from when the sign-in started.
		if !login.started.IsZero() {
			st.ExpiresAt = login.started.Add(deviceCodeLife).UTC().Format(time.RFC3339)
			st.NextCheckAt = login.started.Add(devicePoll).UTC().Format(time.RFC3339)
			st.Every = int(devicePoll / time.Second)
		}
		if url, code, msg, ok := parseDeviceCode(string(login.proc.Snapshot())); ok {
			st.State = "waiting"
			st.DeviceURL = url
			st.DeviceCode = code
			st.DeviceMessage = msg
			return st, nil
		}
		st.State = "waiting"
		st.DeviceURL = login.url
		st.DeviceCode = login.code
		st.DeviceMessage = login.msg
		return st, nil
	}

	acc, err := d.az.account(ctx)
	if err != nil {
		st.State = "signedOut"
		return st, nil
	}
	subs, err := d.az.subscriptions(ctx)
	if err != nil {
		st.State = "error"
		st.Error = err.Error()
		st.Account = acc.Name
		st.Tenant = acc.Tenant
		return st, nil
	}
	st.State = "signedIn"
	st.Account = acc.Name
	st.Tenant = acc.Tenant
	st.Subscriptions = subs
	return st, nil
}

func (d *daemon) startLogin(ctx context.Context) (Status, error) {
	d.stopLogin()
	loginCtx, cancel := context.WithTimeout(context.Background(), loginTimeout)
	wait, err := d.az.startLogin(loginCtx)
	if err != nil {
		cancel()
		return Status{}, err
	}
	wait.started = d.cfg.Now()
	d.mu.Lock()
	d.login = wait
	d.mu.Unlock()
	go d.finishLogin(wait, cancel)
	return d.status(ctx)
}

func (d *daemon) finishLogin(wait *loginWait, cancel context.CancelFunc) {
	defer cancel()
	_, _ = wait.proc.Wait()
	d.mu.Lock()
	if d.login == wait {
		d.login = nil
	}
	d.mu.Unlock()
	d.forget()
	// Signed in (or the sign-in ended): the page redraws by itself.
	d.notify("loginChanged")
}

func (d *daemon) stopLogin() {
	d.mu.Lock()
	wait := d.login
	d.login = nil
	d.mu.Unlock()
	if wait != nil && wait.proc != nil {
		_ = wait.proc.Kill()
	}
}

// endSignIn runs logout and ends what stood for the sign-in.
func (d *daemon) endSignIn(ctx context.Context, logout func(context.Context) error) error {
	d.stopLogin()
	defer d.forget()
	if err := logout(ctx); err != nil {
		return err
	}
	return d.endMacPlaceholders()
}

func (d *daemon) kubernetesInstalled() bool {
	if d.cfg.PluginsDir == "" {
		return false
	}
	st, err := os.Stat(filepath.Join(d.cfg.PluginsDir, "kubernetes"))
	return err == nil && st.IsDir()
}

func uniqueIDs(ids []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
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
