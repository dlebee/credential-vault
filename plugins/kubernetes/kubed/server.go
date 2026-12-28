package main

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"sort"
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
	KubeSocket    string
	DataDir       string
	StateDir      string
	Now           func() time.Time
	Runner        Runner
	// Integrations reaches provider plugins. Nil uses CV_INTEGRATION_SOCKET.
	Integrations integrator
	// ClaimAfter is when, counted from the start, kubed asks the provider
	// plugins to claim stored clusters whose sign-in nobody has claimed
	// yet. Empty asks only when such a cluster is used or the tab is
	// opened.
	ClaimAfter []time.Duration
}

// claimAfter gives the provider plugins time to start beside kubed.
var claimAfter = []time.Duration{2 * time.Second, 10 * time.Second, 30 * time.Second}

func configFromEnv(getenv func(string) string) (config, error) {
	cfg := config{
		Vault:         strings.TrimSpace(getenv("CV_VAULT")),
		ControlSocket: strings.TrimSpace(getenv("CV_CONTROL_SOCKET")),
		KubeSocket:    strings.TrimSpace(getenv("CV_CHANNEL_KUBECTL_SOCKET")),
		DataDir:       strings.TrimSpace(getenv("CV_DATA_DIR")),
		Now:           time.Now,
		Runner:        execRunner{},
		Integrations:  socketIntegrator{path: strings.TrimSpace(getenv("CV_INTEGRATION_SOCKET"))},
		ClaimAfter:    claimAfter,
	}
	if cfg.Vault == "" {
		return config{}, errors.New("CV_VAULT is empty")
	}
	if cfg.ControlSocket == "" {
		return config{}, errors.New("CV_CONTROL_SOCKET is empty")
	}
	if cfg.KubeSocket == "" {
		return config{}, errors.New("CV_CHANNEL_KUBECTL_SOCKET is empty")
	}
	if cfg.DataDir == "" {
		return config{}, errors.New("CV_DATA_DIR is empty")
	}
	cfg.StateDir = cfg.DataDir
	return cfg, nil
}

type daemon struct {
	cfg     config
	store   *store
	proxy   *proxy
	run     Runner
	jobs    jobHub
	integ   integrator
	signIns *signIns

	// found is the last discovery's clusters by id: only a cluster a
	// provider listed can be fetched.
	foundMu sync.Mutex
	found   map[string]discovered
}

func serve(ctx context.Context, cfg config) error {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Runner == nil {
		cfg.Runner = execRunner{}
	}
	if cfg.StateDir == "" {
		cfg.StateDir = cfg.DataDir
	}
	if cfg.StateDir == "" {
		return errors.New("CV_DATA_DIR is empty")
	}
	st, err := openStore(cfg.StateDir, cfg.Now)
	if err != nil {
		return err
	}
	st.home = homeKubeFor(os.Getenv("HOME"), cfg.DataDir, cfg.Vault)
	st.writeHome() // clusters already in the vault, at every start
	integ := cfg.Integrations
	if integ == nil {
		integ = socketIntegrator{}
	}
	signs := &signIns{integ: integ, now: cfg.Now}
	d := &daemon{
		cfg:     cfg,
		store:   st,
		run:     cfg.Runner,
		proxy:   &proxy{store: st, signIns: signs, now: cfg.Now},
		integ:   integ,
		signIns: signs,
	}
	go d.claimStored(ctx, cfg.ClaimAfter)

	if err := removeStaleSocket(cfg.ControlSocket); err != nil {
		return fmt.Errorf("control socket: %w", err)
	}
	if err := removeStaleSocket(cfg.KubeSocket); err != nil {
		return fmt.Errorf("kubectl socket: %w", err)
	}
	control, err := net.Listen("unix", cfg.ControlSocket)
	if err != nil {
		return fmt.Errorf("listen control: %w", err)
	}
	defer control.Close()
	defer os.Remove(cfg.ControlSocket)

	kube, err := net.Listen("unix", cfg.KubeSocket)
	if err != nil {
		return fmt.Errorf("listen kubectl: %w", err)
	}
	defer kube.Close()
	defer os.Remove(cfg.KubeSocket)

	// HTTP/2 without TLS (prior knowledge) as well as HTTP/1.1: the Mac
	// ends TLS and offers h2, so kubectl and cluster watchers send every
	// request for a cluster over one connection. A vault can hold only a
	// few hundred connections from the Mac at once.
	protos := new(http.Protocols)
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	httpSrv := &http.Server{
		Handler:           d.proxy,
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Protocols:         protos,
		// Watches are streams that stay open: a cluster watcher keeps
		// hundreds on one connection. Go's default is 250 per connection.
		HTTP2: &http.HTTP2Config{MaxConcurrentStreams: 1000},
	}

	errc := make(chan error, 2)
	go func() {
		err := httpSrv.Serve(kube)
		if err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
			errc <- fmt.Errorf("kubectl: %w", err)
			return
		}
		errc <- nil
	}()
	go func() {
		errc <- serveControl(ctx, control, d)
	}()

	select {
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(shutdownCtx)
		_ = control.Close()
		_ = kube.Close()
		<-errc
		<-errc
		_ = st.flush()
		return nil
	case err := <-errc:
		_ = httpSrv.Close()
		_ = control.Close()
		_ = kube.Close()
		<-errc
		_ = st.flush()
		if err != nil {
			return err
		}
		return errors.New("server stopped")
	}
}

// claimStored asks the provider plugins, a few times after the start, to
// claim stored clusters whose sign-in command nobody has claimed: clusters
// kept from a version that ran the command itself. Once claimed, kubectl
// in the vault's shell has their sign-in again. No token is fetched.
func (d *daemon) claimStored(ctx context.Context, after []time.Duration) {
	var waited time.Duration
	for _, at := range after {
		if !d.store.unclaimed() {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(at - waited):
		}
		waited = at
		cctx, cancel := context.WithTimeout(ctx, jobTimeout)
		d.checkSignIns(cctx, true)
		cancel()
	}
}

func serveControl(ctx context.Context, ln net.Listener, d *daemon) error {
	var wg sync.WaitGroup
	defer wg.Wait()
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	var delay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			// Out of file descriptors: wait and keep serving.
			if delay = delay * 2; delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay > time.Second {
				delay = time.Second
			}
			time.Sleep(delay)
			continue
		}
		delay = 0
		wg.Add(1)
		go func() {
			defer wg.Done()
			serveControlConn(conn, d)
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

func serveControlConn(conn net.Conn, d *daemon) {
	defer conn.Close()
	out := &controlConn{conn: conn}
	d.jobs.setNotify(func(method string, params any) {
		note, err := json.Marshal(map[string]any{
			"jsonrpc": jsonrpcVersion,
			"method":  method,
			"params":  params,
		})
		if err != nil {
			return
		}
		_ = out.write(note)
	})
	defer d.jobs.setNotify(nil)
	in := bufio.NewScanner(conn)
	in.Buffer(make([]byte, 0, 64*1024), maxControlLine)
	for in.Scan() {
		reply := d.handleRPC(in.Bytes())
		if reply != nil {
			if err := out.write(reply); err != nil {
				return
			}
		}
		d.runPendingJob()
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
	result, rpcErr := d.dispatch(req.Method, req.Params)
	if rpcErr != nil {
		return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Error: rpcErr})
	}
	return marshalRPC(rpcResponse{JSONRPC: jsonrpcVersion, ID: req.ID, Result: result})
}

func (d *daemon) dispatch(method string, params json.RawMessage) (any, *rpcError) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	switch method {
	case "status":
		return d.status(ctx)
	case "listClusters":
		return map[string]any{"clusters": d.store.list()}, nil
	case "discover":
		if err := d.queueDiscover(params); err != nil {
			return nil, &rpcError{Code: codeInternal, Message: err.Error()}
		}
		return map[string]any{"started": true}, nil
	case "addClusters":
		if err := d.queueAdd(params); err != nil {
			code := codeInternal
			if err.Error() == "invalid params" || err.Error() == "ids is empty" {
				code = codeInvalidParams
			}
			return nil, &rpcError{Code: code, Message: err.Error()}
		}
		return map[string]any{"started": true}, nil
	case "importKubeconfig":
		if err := d.queueImport(params); err != nil {
			code := codeInternal
			if err.Error() == "invalid params" || err.Error() == "contentBase64 is empty" {
				code = codeInvalidParams
			}
			return nil, &rpcError{Code: code, Message: err.Error()}
		}
		return map[string]any{"started": true}, nil
	case "jobStatus":
		return d.jobs.snapshot(), nil
	case "removeClusters":
		return d.removeClusters(params)
	case "confirmClusters":
		return d.confirmClusters(params)
	case "exportConfig":
		return d.exportConfig(params)
	default:
		return nil, &rpcError{Code: codeMethodNotFound, Message: "method not found"}
	}
}

func (d *daemon) status(ctx context.Context) (any, *rpcError) {
	ver, err := kubectlVersion(ctx, d.run)
	missingKubectl := err != nil
	clusters := d.store.list()
	_, k9sErr := d.run.Look("k9s")
	text := "kubectl"
	levelHint := "ready"
	if missingKubectl {
		text = "kubectl is not installed"
		levelHint = "error"
		ver = ""
	} else {
		text = "kubectl " + ver
	}
	text += fmt.Sprintf(" · %d clusters in %s", len(clusters), d.cfg.Vault)
	// A cluster whose sign-in is another plugin's shows the reason it
	// could not be had, in that plugin's words when it gave one.
	problems := d.checkSignIns(ctx, false)
	if len(problems) > 0 {
		text += " · " + problems[0].Cluster + ": " + problems[0].Reason
		if more := len(problems) - 1; more > 0 {
			text += fmt.Sprintf(" (and %d more cluster%s)", more, plural(more))
		}
		if levelHint == "ready" {
			levelHint = "warning"
		}
	}
	if problems == nil {
		problems = []signInProblem{}
	}
	return map[string]any{
		"vault":          d.cfg.Vault,
		"kubectl":        ver,
		"kubectlMissing": missingKubectl,
		"k9s":            k9sErr == nil,
		"clusters":       len(clusters),
		"signInProblems": problems,
		"text":           text,
		"level":          levelHint,
	}, nil
}

func (d *daemon) addClusters(ctx context.Context, ids []string) (any, error) {
	var added []map[string]string
	var failed []string
	for _, id := range ids {
		item, ok := d.listed(id)
		if !ok {
			// Not from the last list (an app restart, say): ask that
			// provider again before fetching anything.
			plugin, _, _ := strings.Cut(id, "|")
			d.remember(discover(ctx, d.integ, plugin, d.store.sourceIDs()))
			if item, ok = d.listed(id); !ok {
				failed = append(failed, id+": not listed by its plugin")
				continue
			}
		}
		raw, err := fetchKubeconfig(ctx, d.integ, item)
		if err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		// A kubeconfig this cluster's plugin returned but kubed cannot use
		// fails that cluster only; the others still go in.
		parsed, err := parseKubeconfig(raw)
		if err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		if err := checkCA(parsed); err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		host, err := askHostFromServer(parsed.Server)
		if err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		// A sign-in command is accepted only when a plugin in the vault
		// says it is its own; kubed keeps which one.
		signed, err := d.claim(ctx, parsed)
		if err != nil {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		name, err := d.store.uniqueName(item.Name)
		if errors.Is(err, errDotName) {
			failed = append(failed, item.Name+": "+err.Error())
			continue
		}
		if err != nil {
			return nil, err
		}
		meta := clusterMeta{
			Name:     name,
			Where:    item.Where,
			Version:  item.Version,
			Group:    item.Group,
			Host:     host,
			Server:   parsed.Server,
			SourceID: item.ID,
		}
		meta.SignIn, meta.SignInExec = signed.Plugin, signed.Answer.Exec
		if err := d.store.put(meta, raw); err != nil {
			return nil, err
		}
		d.signIns.noteCheck(name, signed.Answer.Problem)
		// via: the plugin whose integration listed it, for the rule.
		via, _, _ := strings.Cut(item.ID, "|")
		added = append(added, addedEntry(name, host, via, parsed))
	}
	if len(added) == 0 && len(failed) > 0 {
		return nil, fmt.Errorf("no cluster was added: %s", strings.Join(failed, "; "))
	}
	if added == nil {
		added = []map[string]string{}
	}
	return map[string]any{"added": added, "failed": failed}, nil
}

// importKubeconfig stores the contexts of a kubeconfig file. A context
// kubed cannot use is left out and reported by name with its reason in
// "failed"; the others still go in. When no context can be used, nothing
// is stored and the error says why the first one was refused.
func (d *daemon) importKubeconfig(ctx context.Context, content, override string) (any, error) {
	raw, err := base64.StdEncoding.DecodeString(content)
	if err != nil {
		return nil, fmt.Errorf("contentBase64 is invalid")
	}
	parts, refused, err := parseKubeconfigContexts(raw)
	if err != nil {
		return nil, err
	}
	// The given name is for a file that holds one cluster.
	if len(parts)+len(refused) != 1 {
		override = ""
	}
	// Every context is checked before any is stored.
	type ready struct {
		name, host string
		file       kubeFile
		signed     signedBy
	}
	var good []ready
	for _, part := range parts {
		name := part.Name
		if override != "" {
			name = override
		}
		host, err := askHostFromServer(part.File.Server)
		if err == nil {
			_, err = checkClusterName(name)
		}
		if err != nil {
			refused = append(refused, refusedContext{What: "cluster", Name: name, Err: err, At: part.At})
			continue
		}
		// A sign-in command is accepted only when a plugin in the vault
		// says it is its own; kubed keeps which one.
		signed, err := d.claim(ctx, part.File)
		if err != nil {
			refused = append(refused, refusedContext{What: "context", Name: name, Err: err, At: part.At})
			continue
		}
		good = append(good, ready{name: name, host: host, file: part.File, signed: signed})
	}
	sort.SliceStable(refused, func(i, j int) bool { return refused[i].At < refused[j].At })
	if len(good) == 0 && len(refused) > 0 {
		first := refused[0]
		msg := fmt.Sprintf("%s %s: %v", first.What, shownName(first.Name), first.Err)
		if more := len(refused) - 1; more > 0 {
			msg += fmt.Sprintf(" (and %d more context%s that cannot be used)", more, plural(more))
		}
		return nil, errors.New(msg)
	}
	added := []map[string]string{}
	for _, g := range good {
		name, err := d.store.uniqueName(g.name)
		if err != nil {
			return nil, err
		}
		raw, err := renderKubeconfig(name, g.file)
		if err != nil {
			return nil, err
		}
		meta := clusterMeta{
			Name:    name,
			Where:   "Imported",
			Version: "",
			Group:   "Imported",
			Host:    g.host,
			Server:  g.file.Server,
		}
		meta.SignIn, meta.SignInExec = g.signed.Plugin, g.signed.Answer.Exec
		if err := d.store.put(meta, raw); err != nil {
			return nil, err
		}
		d.signIns.noteCheck(name, g.signed.Answer.Problem)
		added = append(added, addedEntry(name, g.host, "", g.file))
	}
	return map[string]any{"added": added, "failed": failedContexts(refused)}, nil
}

// claim asks the plugins in the vault whose sign-in k's exec entry is.
// A kubeconfig without one needs nobody. No token is fetched.
func (d *daemon) claim(ctx context.Context, k kubeFile) (signedBy, error) {
	if k.Exec == nil {
		return signedBy{}, nil
	}
	return d.signIns.ask(ctx, k, true, "")
}

// maxFailedShown keeps the list of refused contexts short enough to read
// in the tab, whatever the file holds.
const maxFailedShown = 20

// failedContexts writes the refused contexts as "name: reason" lines.
func failedContexts(refused []refusedContext) []string {
	var out []string
	for i, r := range refused {
		if i == maxFailedShown {
			more := len(refused) - i
			out = append(out, fmt.Sprintf("and %d more context%s", more, plural(more)))
			break
		}
		out = append(out, shownName(r.Name)+": "+r.Err.Error())
	}
	return out
}

// shownName is a context's name as the file wrote it, cut to the length
// of a cluster name.
func shownName(name string) string {
	name = strings.TrimSpace(name)
	if r := []rune(name); len(r) > 63 {
		name = string(r[:63]) + "…"
	}
	if name == "" {
		return "(no name)"
	}
	return name
}

func plural(n int) string {
	if n == 1 {
		return ""
	}
	return "s"
}

// addedEntry is what the tab is told about a cluster just stored, to ask
// for its address. certNotChecked is there when the kubeconfig turns the
// check of the server's certificate off, so the approval can say so.
func addedEntry(name, host, via string, k kubeFile) map[string]string {
	e := map[string]string{"name": name, "host": host}
	if via != "" {
		e["via"] = via
	}
	if k.Insecure {
		e["certNotChecked"] = "true"
	}
	return e
}

func (d *daemon) removeClusters(params json.RawMessage) (any, *rpcError) {
	var p struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
	}
	before := d.store.list()
	if err := d.store.remove(p.Names); err != nil {
		return nil, &rpcError{Code: codeInternal, Message: err.Error()}
	}
	if d.proxy != nil {
		d.proxy.forget(p.Names)
	}
	return map[string]any{"removed": p.Names, "unusedHosts": unusedHosts(before, d.store.list())}, nil
}

// confirmClusters is called by the tab after the person approved the
// addresses of new clusters in a prompt that named the ones whose
// server certificate is not checked. Only then are those clusters used.
func (d *daemon) confirmClusters(params json.RawMessage) (any, *rpcError) {
	var p struct {
		Names []string `json:"names"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
	}
	confirmed, err := d.store.confirm(p.Names)
	if err != nil {
		return nil, &rpcError{Code: codeInternal, Message: err.Error()}
	}
	return map[string]any{"confirmed": confirmed}, nil
}

func (d *daemon) exportConfig(params json.RawMessage) (any, *rpcError) {
	var p exportParams
	if err := json.Unmarshal(params, &p); err != nil {
		return nil, &rpcError{Code: codeInvalidParams, Message: "invalid params"}
	}
	if p.Vault == "" {
		p.Vault = d.cfg.Vault
	}
	body := renderExport(p, d.store.list())
	return map[string]any{"kubeconfig": body, "name": exportName(p.Vault)}, nil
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

// unusedHosts are the cluster addresses (host:port) that clusters in
// before used and no cluster in after does, so the plugin can drop their
// rules.
func unusedHosts(before, after []clusterMeta) []string {
	inUse := map[string]bool{}
	for _, c := range after {
		if h := hostPort(c.Host); h != "" {
			inUse[h] = true
		}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, c := range before {
		h := hostPort(c.Host)
		if h == "" || inUse[h] || seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// hostPort writes an ask host with its port: example.com -> example.com:443.
func hostPort(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if h == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(h); err == nil {
		return h
	}
	return net.JoinHostPort(h, "443")
}
