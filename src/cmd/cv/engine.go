package main

// The engine: the app runs `cv engine` once and talks to it with one JSON
// object per line on stdin/stdout. Requests are handled concurrently; each
// response carries its request's id. Commands run in a vault stream their
// output as {"id", "event": "line", "line"} messages before the final
// response. Secrets (the recovery phrase) only cross this private pipe
// between the app and its own engine, never argv or disk.

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/audit"
	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/core/recovery"
	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/core/vault"
)

type request struct {
	Host      string     `json:"host,omitempty"` // git-token-check: the git host entry
	ID        int        `json:"id"`
	Op        string     `json:"op"`
	Vault     string     `json:"vault,omitempty"`
	Providers []string   `json:"providers,omitempty"`
	Minutes   int        `json:"minutes,omitempty"`
	Answers   []string   `json:"answers,omitempty"`
	Phrase    string     `json:"phrase,omitempty"`
	Argv      []string   `json:"argv,omitempty"`
	Hosts     []string   `json:"hosts,omitempty"`
	Content   string     `json:"content,omitempty"` // kubeconfig to import
	MemoryMB  int        `json:"memoryMB,omitempty"`
	CPUs      int        `json:"cpus,omitempty"`
	Provider  string     `json:"provider,omitempty"` // cluster-sources: only this cloud plugin
	Clusters  []cluster  `json:"clusters,omitempty"` // cluster-add: the picks
	Context   string     `json:"context,omitempty"`  // cluster-remove
	Confirm   bool       `json:"confirm,omitempty"`  // plugin-remove: the app confirmed deleting a kubeconfig
	Git       *vault.Git `json:"git,omitempty"`      // git-set
	Client    string     `json:"client,omitempty"`   // mcp-pair-begin: the name the user typed
	Pair      string     `json:"pair,omitempty"`     // mcp-revoke, mcp-client: the pairing's id
	On        bool       `json:"on,omitempty"`       // mcp-enable, mcp-client: on or off
}

type vaultInfo struct {
	Name      string        `json:"name"`
	Providers []string      `json:"providers"`
	Open      bool          `json:"open"`
	OpenUntil time.Time     `json:"openUntil,omitempty"`
	Window    int           `json:"windowMinutes"`
	Running   bool          `json:"running"`
	Rules     []runner.Rule `json:"rules"`
	MemoryMB  int           `json:"memoryMB"`
	CPUs      int           `json:"cpus"`
	// Identity is what the vault was last seen signed in as (names only).
	Identity []idFactView `json:"identity,omitempty"`
}

type response struct {
	Checks      []checkItem     `json:"checks,omitempty"`
	ID          int             `json:"id"`
	OK          bool            `json:"ok"`
	Error       string          `json:"error,omitempty"`
	Kind        string          `json:"kind,omitempty"` // denied, invalidated, wrong-phrase, locked, refused, error
	Initialized bool            `json:"initialized,omitempty"`
	Vaults      []vaultInfo     `json:"vaults,omitempty"`
	Words       []string        `json:"words,omitempty"`
	Check       []int           `json:"check,omitempty"` // 1-based word numbers to confirm
	Until       time.Time       `json:"until,omitempty"`
	Recovered   []string        `json:"recovered,omitempty"`
	Audit       []audit.Entry   `json:"audit,omitempty"`
	Event       string          `json:"event,omitempty"` // "line": streamed output, more to come
	Line        string          `json:"line,omitempty"`
	Exit        *int            `json:"exit,omitempty"`
	Output      []string        `json:"output,omitempty"`
	Contexts    []string        `json:"contexts,omitempty"`
	Agent       string          `json:"agent,omitempty"`   // SSH_AUTH_SOCK for the vault's keys
	Pending     []string        `json:"pending,omitempty"` // cluster addresses waiting for approval
	Kubeconfig  string          `json:"kubeconfig,omitempty"`
	Sources     []clusterSource `json:"sources,omitempty"` // cluster-sources
	Failed      []string        `json:"failed,omitempty"`  // cluster-add: picks that couldn't be added
	Catalog     []pluginInfo    `json:"catalog,omitempty"`
	Plugins     []pluginState   `json:"plugins,omitempty"`  // plugins: installed versions, reinstall needed
	Runtimes    []runtimeState  `json:"runtimes,omitempty"` // plugins: the vault's runtimes and their users
	Git         *gitState       `json:"git,omitempty"`
	Vault       string          `json:"vault,omitempty"`   // events: the vault an MCP client asks about
	Pairs       []pairView      `json:"pairs,omitempty"`   // mcp-pairs
	Pairing     *pairingResult  `json:"pairing,omitempty"` // mcp-pair-begin: shown once
	MCPOn       bool            `json:"mcpOn,omitempty"`
	CLIOn       bool            `json:"cliOn,omitempty"`   // cli-check: the gh shim is installed   // mcp-pairs: the MCP server is on
	Desktop     *desktopExt     `json:"desktop,omitempty"` // mcp-pairs: our Claude Desktop extension
}

// pluginInfo is one plugin in the app's catalog, with the hosts it adds.
type pluginInfo struct {
	ID       string        `json:"id"`
	Rules    []runner.Rule `json:"rules"`
	Version  string        `json:"version,omitempty"` // the pinned tools it installs
	Size     int64         `json:"size,omitempty"`    // their download size, runtimes included
	Tools    []string      `json:"tools,omitempty"`
	Runtimes []string      `json:"runtimes,omitempty"` // runtimes it brings (with their dependencies)
}

// catalogOrder is the order plugins appear in, as tabs and in the catalog.
var catalogOrder = []string{"shell", "azure-cli", "kube-context", "github-cli", "git", "digitalocean", "linode", "shell-git"}

const appRequester = "the credential-vault app"

// testExtraAllow lets tests reach a local fake cluster. Never set in the app.
var testExtraAllow []string

// testAllowRun enables the generic "run" op (any command) for tests only.
// The app uses only named ops (azure-login, azure-account, kube-contexts),
// so nothing outside a test can run an arbitrary command, such as one that
// prints a token file (lab e11).
var testAllowRun bool

var (
	errLocked  = errors.New("the vault is locked: unlock it first")
	errRefused = errors.New("refused: that command would print a credential")
)

// Commands that would print a credential are never run for the app.
var deniedCommands = [][]string{
	{"az", "account", "get-access-token"},
	{"kubectl", "config", "view", "--raw"},
	{"kubelogin", "get-token"},
	{"gh", "auth", "token"},
	{"gh", "auth", "git-credential"},
	{"gh", "config", "get", "oauth_token"},
	{"doctl", "auth", "token"},
	{"linode-cli", "lke", "kubeconfig-view"}, // base64 kubeconfig with the cluster token
	{"linode-cli", "get-kubeconfig"},         // --dry-run prints it
	{"linode-cli", "profile", "token-create"},
	{"linode-cli", "account", "client-create"},
	{"linode-cli", "account", "client-reset-secret"},
	{"linode-cli", "object-storage", "keys-create"},
	{"linode-cli", "profile", "tfa-enable"},
	{"linode-cli", "configure"}, // interactive: run it in the vault shell
}

func refused(argv []string) bool {
	joined := " " + strings.Join(argv, " ") + " "
	for _, d := range deniedCommands {
		if strings.Contains(joined, " "+strings.Join(d, " ")+" ") {
			return true
		}
	}
	// Database credentials (mysql-creds-view and the like).
	if len(argv) > 0 && argv[0] == "linode-cli" && (strings.Contains(joined, "creds") || strings.Contains(joined, "credentials") || strings.Contains(joined, "secret")) {
		return true
	}
	return false
}

// engine holds the running vaults. A vault VM runs only while its window is
// open: locking, destroying or the window ending powers it off.
type engine struct {
	log    audit.Log
	start  runner.Starter
	mu     sync.Mutex // vault state and pending setup
	outMu  sync.Mutex
	enc    *json.Encoder
	vms    map[string]runner.Vault
	kube   map[string]*kubeServer
	agents map[string]net.Listener
	kctx   map[string][]string // kube contexts found inside each vault
	git    map[string]*gitServer
	// installing serializes plugin installs and removals per vault.
	installing map[string]*sync.Mutex
	missing    map[string]string // reinstall-needed plugins last audited, per vault

	pendingPhrase string
	pendingCheck  []int

	mcp        mcpState      // the MCP server's memory (mcp.go)
	events     chan response // pushed to the app with id 0 (see push)
	mcpChanged chan struct{} // MCP turned on or off (serveMCP)
}

func runEngine(in io.Reader, out io.Writer, log audit.Log, start runner.Starter) {
	e := &engine{log: log, start: start, enc: json.NewEncoder(out), vms: map[string]runner.Vault{},
		kube: map[string]*kubeServer{}, kctx: loadAllContexts(), agents: map[string]net.Listener{},
		git: map[string]*gitServer{}, missing: map[string]string{}, events: make(chan response, 64), mcpChanged: make(chan struct{}, 1)}
	cleanDownloads()
	// No VM outlives the engine, so no window does either.
	if list, err := vault.List(); err == nil {
		for _, s := range list {
			if s.Open() {
				vault.Lock(s.Name)
			}
		}
	}
	e.mu.Lock()
	e.syncKube()
	e.mu.Unlock()
	writeHelperPointer()
	stop := make(chan struct{})
	var bg sync.WaitGroup // stopped before runEngine returns, so nothing outlives it
	bg.Add(5)
	go func() { defer bg.Done(); e.watchWindows(stop) }()
	go func() { defer bg.Done(); e.serveShells(stop) }()
	go func() { defer bg.Done(); e.serveExec(stop) }()
	go func() { defer bg.Done(); e.serveMCP(stop) }()
	go func() { defer bg.Done(); e.sendEvents(stop) }()
	defer e.stopAgents()

	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64*1024), 64*1024)
	var wg sync.WaitGroup
	for sc.Scan() {
		var req request
		if err := json.Unmarshal(sc.Bytes(), &req); err != nil {
			e.send(response{Error: "bad request", Kind: "error"})
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); e.send(e.handle(req)) }()
	}
	close(stop)
	bg.Wait()
	e.mu.Lock()
	for name := range e.vms {
		e.stopVM(name)
		vault.Lock(name)
	}
	for _, gs := range e.git {
		gs.srv.Close()
	}
	e.mu.Unlock()
	wg.Wait()
}

func (e *engine) send(r response) {
	e.outMu.Lock()
	defer e.outMu.Unlock()
	e.enc.Encode(r)
}

// watchWindows powers a vault off when its window ends.
func (e *engine) watchWindows(stop chan struct{}) {
	t := time.NewTicker(time.Second)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		e.mu.Lock() // read the list under the lock, so an unlock in progress can't race it
		list, err := vault.List()
		if err != nil {
			e.mu.Unlock()
			continue
		}
		for _, s := range list {
			if _, ok := e.vms[s.Name]; ok && !s.Open() {
				e.stopVM(s.Name)
				vault.Lock(s.Name)
				record(e.log, "vault.lock", s.Name, nil, map[string]string{"reason": "window ended; vault powered off"})
			}
		}
		e.mu.Unlock()
	}
}

// syncKube keeps one local listener per kube-context vault and rewrites the
// stand-in kubeconfig. Callers hold e.mu.
func (e *engine) syncKube() {
	list, _ := vault.List()
	want := map[string]bool{}
	for _, s := range list {
		for _, p := range s.Providers {
			if p == "kube-context" {
				want[s.Name] = true
			}
		}
	}
	for name, ks := range e.kube {
		if !want[name] {
			ks.srv.Close()
			delete(e.kube, name)
			delete(e.kctx, name)
		}
	}
	for name := range want {
		e.startKube(name)
	}
	e.syncAgents(list)
	e.syncGit(list)
	if _, _, err := e.syncGitConfig(list); err != nil {
		record(e.log, "vault.git", "", err, map[string]string{"event": "git config sync"})
	}
	if len(e.kube) > 0 || fileExists(KubeconfigPath()) {
		writeKubeconfig(e.kube, e.kctx)
	}
}

// reapplyAllow pushes a vault's current rules to its running VM. Holds e.mu.
func (e *engine) reapplyAllow(name string) {
	v, ok := e.vms[name]
	if !ok {
		return
	}
	if s, ok := statusOf(name); ok {
		v.SetAllow(allowList(s))
	}
}

// allowList is every host:port a vault may reach: its plugins' rules, the
// cluster addresses approved with Touch ID, and its git HTTPS hosts.
func allowList(s vault.Status) []string {
	out := append(runner.AllowFor(s.Providers), s.Approved...)
	for _, r := range gitRules(s) {
		out = append(out, r.Host)
	}
	return append(out, testExtraAllow...)
}

// clusterHosts asks the vault which API servers its kubeconfig names, and
// returns the ones not yet approved.
func (e *engine) pendingClusterHosts(name string, v runner.Vault) []string {
	var hosts []string
	v.Run([]string{"kubectl", "config", "view", "-o", "jsonpath={range .clusters[*]}{.cluster.server}{\"\\n\"}{end}"}, 30*time.Second, func(l string) {
		u, err := url.Parse(strings.TrimSpace(l))
		if err != nil || u.Host == "" || u.Scheme != "https" {
			return
		}
		h := u.Host
		if u.Port() == "" {
			h += ":443"
		}
		hosts = append(hosts, strings.ToLower(h))
	})
	var rules []string
	if s, ok := statusOf(name); ok {
		rules = allowList(s)
	}
	var pending []string
	seen := map[string]bool{}
	for _, h := range hosts {
		ok := false
		for _, r := range rules {
			if runner.Match(r, h) {
				ok = true
				break
			}
		}
		if !ok && !seen[h] {
			seen[h] = true
			pending = append(pending, h)
		}
	}
	return pending
}

// rulesOf is the plugins' rules plus the addresses the owner approved with
// Touch ID (such as clusters from the vault's kubeconfig) and git hosts.
func rulesOf(s vault.Status) []runner.Rule {
	rules := runner.RulesFor(s.Providers)
	for _, h := range s.Approved {
		rules = append(rules, runner.Rule{Host: h, Reason: "cluster in this vault's kubeconfig, approved by you", From: "Kubernetes"})
	}
	return append(rules, gitRules(s)...)
}

func orDefault(v, d int) int {
	if v == 0 {
		return d
	}
	return v
}

func fileExists(p string) bool { _, err := os.Stat(p); return err == nil }

// refreshContexts asks the vault which contexts its kubeconfig has.
func (e *engine) refreshContexts(name string) ([]string, error) {
	e.mu.Lock()
	v, ok := e.vms[name]
	e.mu.Unlock()
	if !ok {
		return nil, errLocked
	}
	var out []string
	code, err := v.Run([]string{"kubectl", "config", "get-contexts", "-o", "name"}, 30*time.Second, func(l string) {
		if l = strings.TrimSpace(l); l != "" && !strings.Contains(l, " ") {
			out = append(out, l)
		}
	})
	if err != nil {
		return nil, err
	}
	if code != 0 {
		// kubectl failed (not installed yet, or no kubeconfig): keep the
		// clusters we knew rather than wiping the Mac's kubeconfig files.
		e.mu.Lock()
		known := append([]string(nil), e.kctx[name]...)
		e.mu.Unlock()
		return known, nil
	}
	e.mu.Lock()
	e.kctx[name] = out
	saveContexts(name, out)
	e.syncKube()
	e.mu.Unlock()
	e.noteKubeIdentity(name, out)
	return out, nil
}

// stopVM powers a vault off. Git stops routing through it first (e13 G3).
// Callers hold e.mu.
func (e *engine) stopVM(name string) {
	v, ok := e.vms[name]
	if !ok {
		return
	}
	delete(e.vms, name)
	delete(e.missing, name)
	list, _ := vault.List()
	e.writeActiveGit(list)
	if gs, ok := e.git[name]; ok {
		gs.tr.CloseIdleConnections()
	}
	v.Stop()
}

func (e *engine) handle(req request) response {
	switch req.Op {
	case "run", "azure-login", "azure-account", "github-login", "github-status", "do-account", "linode-account":
		return e.runIn(req) // long-running: doesn't hold the state lock
	case "git-keys", "git-keygen":
		return e.gitOp(req)
	case "mcp-pair-begin":
		r, err := e.pairClient(context.Background(), req.Client)
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: kindOf(err)}
		}
		return response{ID: req.ID, OK: true, Pairing: &r}
	case "mcp-enable":
		if err := e.setMCPEnabled(req.On); err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true, MCPOn: req.On}
	case "mcp-client":
		if err := e.setClientOff(req.Pair, !req.On); err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true}
	case "mcp-desktop":
		path, err := e.desktopExtension(context.Background())
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true, Line: path}
	case "mcp-pair-show":
		r, err := showPairing(req.Pair)
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true, Pairing: &r}
	case "mcp-pairs":
		d := installedDesktopExt()
		res := response{ID: req.ID, OK: true, Pairs: []pairView{}, MCPOn: mcpEnabled(), Desktop: &d}
		for _, p := range loadPairs() {
			res.Pairs = append(res.Pairs, p.view())
		}
		return res
	case "mcp-revoke":
		if err := e.revokePair(req.Pair); err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true}
	case "cluster-sources":
		return e.clusterSources(req)
	case "cluster-add":
		return e.clusterAdd(req)
	case "cluster-remove":
		return e.clusterRemove(req)
	case "plugins":
		return e.pluginsOp(req)
	case "plugin-add":
		return e.pluginAdd(req)
	case "plugin-update":
		return e.pluginUpdate(req)
	case "plugin-remove":
		return e.pluginRemove(req)
	case "git-https":
		return e.gitGet(req)
	case "git-set":
		return e.gitSet(req)
	case "git-host-check":
		return e.gitHostCheck(req)
	case "kube-import":
		e.mu.Lock()
		v, ok := e.vms[req.Vault]
		e.mu.Unlock()
		if !ok {
			return response{ID: req.ID, Error: errLocked.Error(), Kind: "locked"}
		}
		if p, _ := providersOf(req.Vault); !has(p, "kube-context") {
			return response{ID: req.ID, Error: "add Kubernetes to this vault first", Kind: "error"}
		}
		if len(req.Content) == 0 || len(req.Content) > 1<<20 {
			return response{ID: req.ID, Error: "the kubeconfig is empty or larger than 1 MB", Kind: "error"}
		}
		out, err := v.Admin("kube-import\n" + base64.StdEncoding.EncodeToString([]byte(req.Content)))
		if err == nil && !strings.HasPrefix(out, "ok") {
			err = errors.New(strings.TrimSpace(strings.TrimPrefix(out, "error ")))
		}
		record(e.log, "vault.kube", req.Vault, err, map[string]string{"event": "kubeconfig imported"})
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		ctxs, _ := e.refreshContexts(req.Vault)
		return response{ID: req.ID, OK: true, Contexts: ctxs, Kubeconfig: VaultKubeconfigPath(req.Vault)}
	case "kube-check":
		return response{ID: req.ID, OK: true, Checks: e.kubeCheck(req.Vault)}
	case "kube-fix":
		e.kubeFix()
		record(e.log, "vault.kube", req.Vault, nil, map[string]string{"event": "setup fixed"})
		return response{ID: req.ID, OK: true, Checks: e.kubeCheck(req.Vault)}
	case "git-token-check":
		return e.gitTokenCheck(req)
	case "cli-check":
		return response{ID: req.ID, OK: true, Checks: cliCheck(), CLIOn: cliOn()}
	case "cli-fix", "cli-remove":
		var err error
		if req.Op == "cli-fix" {
			err = cliFix()
		} else {
			err = cliRemove()
		}
		record(e.log, "vault.exec", "", err, map[string]string{"event": map[bool]string{true: "gh in Terminal turned on", false: "gh in Terminal turned off"}[req.Op == "cli-fix"]})
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: "error"}
		}
		return response{ID: req.ID, OK: true, Checks: cliCheck(), CLIOn: cliOn()}
	case "git-check":
		return response{ID: req.ID, OK: true, Checks: e.gitCheck(req.Vault)}
	case "git-fix":
		err := e.gitFix(req.Vault)
		record(e.log, "vault.git", req.Vault, err, map[string]string{"event": "setup fixed"})
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: kindOf(err)}
		}
		return response{ID: req.ID, OK: true, Checks: e.gitCheck(req.Vault)}
	case "kube-contexts":
		ctxs, err := e.refreshContexts(req.Vault)
		if err != nil {
			return response{ID: req.ID, Error: err.Error(), Kind: kindOf(err)}
		}
		var pending []string
		e.mu.Lock()
		v, ok := e.vms[req.Vault]
		e.mu.Unlock()
		if ok {
			pending = e.pendingClusterHosts(req.Vault, v)
		}
		return response{ID: req.ID, OK: true, Contexts: ctxs, Kubeconfig: VaultKubeconfigPath(req.Vault), Pending: pending}
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	res := response{ID: req.ID}
	fail := func(err error) response {
		res.OK, res.Error, res.Kind = false, err.Error(), kindOf(err)
		return res
	}

	switch req.Op {
	case "status":
		res.OK, res.Initialized = true, vault.Initialized()
		list, err := vault.List()
		if err != nil {
			return fail(err)
		}
		for _, s := range list {
			_, running := e.vms[s.Name]
			vi := vaultInfo{Name: s.Name, Providers: s.Providers, Open: s.Open(), Window: int(s.Window.Minutes()), Running: running, Rules: rulesOf(s),
				MemoryMB: orDefault(s.MemoryMB, 1024), CPUs: orDefault(s.CPUs, 2), Identity: identityViews(s.Name)}
			if vi.Open {
				vi.OpenUntil = s.OpenUntil
			}
			res.Vaults = append(res.Vaults, vi)
		}

	case "init-begin":
		if vault.Initialized() {
			return fail(errors.New("already set up on this Mac"))
		}
		p, err := recovery.NewPhrase()
		if err != nil {
			return fail(err)
		}
		a, b := pickTwo()
		e.pendingPhrase, e.pendingCheck = p, []int{a + 1, b + 1}
		res.OK, res.Words, res.Check = true, recovery.Words(p), e.pendingCheck

	case "init-confirm":
		if e.pendingPhrase == "" {
			return fail(errors.New("start setup first"))
		}
		ws := recovery.Words(e.pendingPhrase)
		match := len(req.Answers) == 2
		for i := 0; match && i < 2; i++ {
			match = strings.ToLower(strings.TrimSpace(req.Answers[i])) == ws[e.pendingCheck[i]-1]
		}
		phrase := e.pendingPhrase
		e.pendingPhrase, e.pendingCheck = "", nil
		if !match {
			err := errors.New("that word doesn't match your copy. Nothing was saved; you'll get a new phrase")
			record(e.log, "setup.init", "", err, map[string]string{"via": "app"})
			return fail(err)
		}
		err := vault.Init(phrase)
		record(e.log, "setup.init", "", err, map[string]string{"via": "app"})
		if err != nil {
			return fail(err)
		}
		res.OK = true

	case "create":
		m := req.Minutes
		if m <= 0 {
			m = 10
		}
		_, err := vault.Create(req.Vault, req.Providers, time.Duration(m)*time.Minute)
		record(e.log, "vault.create", req.Vault, err, map[string]string{"providers": strings.Join(req.Providers, ","), "via": "app"})
		if err != nil {
			return fail(err)
		}
		e.syncKube()
		res.OK = true

	case "unlock":
		until, err := e.unlockLocked(context.Background(), req.Vault, time.Duration(req.Minutes)*time.Minute, unlockAsk{actor: "you", reason: func(label, dur string) string {
			return fmt.Sprintf("unlock %s for %s (asked by %s)", label, dur, appRequester)
		}})
		if err != nil {
			return fail(err)
		}
		res.OK, res.Until = true, until

	case "set-providers":
		err := vault.SetProviders(req.Vault, req.Providers)
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"providers": strings.Join(req.Providers, ",")})
		if err != nil {
			return fail(err)
		}
		e.reapplyAllow(req.Vault)
		e.syncKube()
		res.OK = true

	case "approve-hosts":
		err := vault.Approve(req.Vault, req.Hosts)
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"approved": strings.Join(req.Hosts, ",")})
		if err != nil {
			return fail(err)
		}
		e.reapplyAllow(req.Vault)
		res.OK = true

	case "set-resources":
		err := vault.SetResources(req.Vault, req.MemoryMB, req.CPUs)
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"memory": fmt.Sprintf("%d MB", req.MemoryMB), "cpus": fmt.Sprint(req.CPUs)})
		if err != nil {
			return fail(err)
		}
		res.OK = true

	case "set-window":
		err := vault.SetWindow(req.Vault, time.Duration(req.Minutes)*time.Minute)
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"window": vault.Human(time.Duration(req.Minutes) * time.Minute)})
		if err != nil {
			return fail(err)
		}
		res.OK = true

	case "extend":
		if _, ok := e.vms[req.Vault]; !ok {
			return fail(errLocked)
		}
		until, err := vault.Extend(req.Vault)
		d := map[string]string{"event": "window extended"}
		if err == nil {
			d["until"] = until.Format(time.RFC3339)
		}
		record(e.log, "vault.unlock", req.Vault, err, d)
		if err != nil {
			return fail(err)
		}
		res.OK, res.Until = true, until

	case "lock":
		if err := e.lockLocked(req.Vault, "you", "locked by you; vault powered off"); err != nil {
			return fail(err)
		}
		res.OK = true

	case "destroy":
		e.stopVM(req.Vault)
		err := vault.Destroy(req.Vault)
		record(e.log, "vault.destroy", req.Vault, err, nil)
		if err != nil {
			return fail(err)
		}
		delete(e.kctx, req.Vault)
		os.Remove(contextsPath(req.Vault))
		e.syncKube()
		res.OK = true

	case "recover":
		for name := range e.vms {
			e.stopVM(name)
			vault.Lock(name)
		}
		names, err := vault.RecoverAll(req.Phrase)
		record(e.log, "vault.recover", strings.Join(names, ","), err, map[string]string{"via": "app"})
		if err != nil {
			return fail(err)
		}
		res.OK, res.Recovered = true, names

	case "reset":
		for name := range e.vms {
			e.stopVM(name)
		}
		e.pendingPhrase, e.pendingCheck = "", nil
		err := vault.Reset()
		record(e.log, "setup.reset", "", err, map[string]string{"what": "all vaults and the recovery key deleted"})
		if err != nil {
			return fail(err)
		}
		e.kctx = map[string][]string{}
		if fs, _ := filepath.Glob(filepath.Join(kubeDir(), "*.contexts.json")); fs != nil {
			for _, f := range fs {
				os.Remove(f)
			}
		}
		e.syncKube()
		os.Remove(KubeconfigPath())
		res.OK = true

	case "catalog":
		for _, id := range catalogOrder {
			if p, ok := pinFor(id); ok && p.Parent != "" {
				continue // an extra: offered in its parent's tab
			}
			if vault.Providers[id] {
				pi := pluginInfo{ID: id, Rules: append([]runner.Rule{}, runner.RulesFor([]string{id})...)}
				if p, ok := pinFor(id); ok {
					pi.Runtimes, _ = runtimeOrder(p.Runtimes)
					pi.Version, pi.Size = p.Version, p.size()+runtimesSize(pi.Runtimes)
					for _, a := range p.Artifacts {
						if a.Bin != "" {
							pi.Tools = append(pi.Tools, a.Bin)
						}
					}
					if n, _, ok := strings.Cut(p.Entry, "="); ok {
						pi.Tools = append(pi.Tools, n)
					}
				}
				res.Catalog = append(res.Catalog, pi)
			}
		}
		res.OK = true

	case "audit":
		es, err := e.log.Read()
		if err != nil {
			return fail(err)
		}
		if n, verr := e.log.Verify(); verr != nil {
			return fail(fmt.Errorf("audit log check failed after %d entries: %w", n, verr))
		}
		res.OK, res.Audit = true, es

	default:
		return fail(fmt.Errorf("unknown op %q", req.Op))
	}
	return res
}

func (e *engine) recordEgress(name string, g runner.Egress) {
	d := map[string]string{"target": g.Target}
	var err error
	if g.Allowed && g.Err == "" {
		d["sent"] = fmt.Sprint(g.Sent)
		d["received"] = fmt.Sprint(g.Received)
		d["duration"] = g.Duration.Round(time.Millisecond).String()
	} else {
		err = errors.New(g.Err)
	}
	res := "ok"
	if !g.Allowed {
		res = "denied"
	} else if err != nil {
		res = "error"
	}
	if err != nil {
		d["error"] = err.Error()
	}
	if _, aerr := e.log.Append(audit.Entry{Actor: "vault:" + name, Event: "vault.network", Vault: name, Result: res, Detail: d}); aerr != nil {
		_ = aerr
	}
}

// runIn runs a command inside a running vault, streaming its output.
func (e *engine) runIn(req request) response {
	return e.runInWith(req, func(l string) { e.send(response{ID: req.ID, Event: "line", Line: l}) })
}

// runInWith is runIn sending each output line to onLine (nil: nowhere).
// The sign-in checks (azure-account, github-status, do-account,
// linode-account) also update the vault's identity card.
func (e *engine) runInWith(req request, onLine func(string)) response {
	res := response{ID: req.ID}
	argv := req.Argv
	timeout := 2 * time.Minute
	switch req.Op {
	case "azure-login":
		argv, timeout = []string{"az", "login", "--use-device-code", "-o", "none"}, 15*time.Minute
	case "azure-account":
		argv = []string{"az", "account", "show", "-o", "json"}
	case "github-login":
		argv, timeout = []string{"gh", "auth", "login", "--hostname", "github.com", "--git-protocol", "https", "--web"}, 15*time.Minute
	case "github-status":
		argv = []string{"gh", "auth", "status", "--hostname", "github.com"}
	case "do-account":
		argv = []string{"doctl", "account", "get", "--format", "Email,Status", "--no-header"}
	case "linode-account":
		argv = []string{"linode-cli", "account", "view", "--text", "--no-headers", "--format", "email"}
	}
	if req.Op == "run" && !testAllowRun {
		res.Error, res.Kind = "arbitrary commands are not available; use the vault shell", "refused"
		return res
	}
	if len(argv) == 0 {
		res.Error, res.Kind = "no command", "error"
		return res
	}
	if refused(argv) {
		record(e.log, "vault.run", req.Vault, errRefused, map[string]string{"command": strings.Join(argv, " ")})
		res.Error, res.Kind = errRefused.Error(), "refused"
		return res
	}
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	var lines []string
	exit, err := v.Run(argv, timeout, func(l string) {
		lines = append(lines, l)
		if onLine != nil {
			onLine(l)
		}
	})
	d := map[string]string{"command": strings.Join(argv, " ")}
	if err == nil {
		d["exit"] = fmt.Sprint(exit)
	}
	record(e.log, "vault.run", req.Vault, err, d)
	if err != nil {
		res.Error, res.Kind = err.Error(), "error"
		return res
	}
	e.noteSignIn(req.Vault, req.Op, exit, lines)
	res.OK, res.Exit, res.Output = exit == 0, &exit, lines
	if exit != 0 {
		res.Error, res.Kind = fmt.Sprintf("the command exited with code %d", exit), "error"
	}
	return res
}

// gitOp lists or creates SSH keys inside the vault. Only public keys come out.
func (e *engine) gitOp(req request) response {
	res := response{ID: req.ID}
	e.mu.Lock()
	v, ok := e.vms[req.Vault]
	e.mu.Unlock()
	if !ok {
		res.Error, res.Kind = errLocked.Error(), "locked"
		return res
	}
	op := "pubkeys"
	if req.Op == "git-keygen" {
		op = "keygen id_ed25519_" + req.Vault
	}
	out, err := v.Admin(op)
	if err == nil && strings.HasPrefix(out, "error ") {
		err = errors.New(strings.TrimSpace(strings.TrimPrefix(out, "error ")))
	}
	if req.Op == "git-keygen" && err == nil {
		record(e.log, "vault.git", req.Vault, nil, map[string]string{"event": "key created"})
	}
	if err != nil {
		res.Error, res.Kind = err.Error(), "error"
		return res
	}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			res.Output = append(res.Output, l)
		}
	}
	res.OK, res.Agent = true, agentSocket(req.Vault)
	return res
}

func kindOf(err error) string {
	switch {
	case errors.Is(err, keystore.ErrDenied):
		return "denied"
	case errors.Is(err, keystore.ErrInvalidated):
		return "invalidated"
	case errors.Is(err, keystore.ErrCancelled):
		return "cancelled"
	case errors.Is(err, vault.ErrWrongPhrase):
		return "wrong-phrase"
	case errors.Is(err, errLocked):
		return "locked"
	case errors.Is(err, errRefused):
		return "refused"
	}
	return "error"
}

// unlockAsk says who asked for an unlock: the audit actor, the Touch ID
// reason (from the vault's label and the window, see vault.UnlockAsked)
// and extra audit detail.
type unlockAsk struct {
	actor  string
	reason func(label, dur string) string
	detail map[string]string
}

// unlockLocked is the one unlock path, for the app and for MCP clients:
// Touch ID, boot the vault VM with the disk key, then git hosts, the
// active git config, the cluster list and the sign-in names. Callers hold
// e.mu. d 0 is the vault's window. ctx withdraws a waiting prompt.
func (e *engine) unlockLocked(ctx context.Context, name string, d time.Duration, ask unlockAsk) (time.Time, error) {
	var allow []string
	var memMB, cpus int
	st, known := statusOf(name)
	if known {
		allow = allowList(st)
		memMB, cpus = st.MemoryMB, st.CPUs
	}
	t0 := time.Now()
	until, err := vault.UnlockAsked(ctx, name, d, ask.reason, func(diskKey []byte) error {
		if _, running := e.vms[name]; running {
			return nil // already running: Touch ID only extends the window
		}
		v, err := e.start(runner.Spec{Name: name, DataDisk: vault.DataDisk(name), Allow: allow,
			MemoryMB: memMB, CPUs: cpus,
			OnEgress: func(g runner.Egress) { e.recordEgress(name, g) },
			OnCommand: func(cmd string) {
				if g, ok := strings.CutPrefix(cmd, "[git-audit] "); ok {
					ev := "vault.git"
					if strings.HasPrefix(g, "plugin ") {
						ev = "vault.plugin"
					}
					record(e.log, ev, name, nil, map[string]string{"event": g})
					return
				}
				record(e.log, "vault.shell.command", name, nil, map[string]string{"command": cmd})
			}}, diskKey)
		if err != nil {
			return err
		}
		e.vms[name] = v
		return nil
	})
	d2 := map[string]string{}
	for k, v := range ask.detail {
		d2[k] = v
	}
	if err == nil {
		d2["until"] = until.Format(time.RFC3339)
		d2["boot"] = time.Since(t0).Round(time.Millisecond).String()
	}
	recordAs(e.log, ask.actor, "vault.unlock", name, err, d2)
	if err != nil {
		return time.Time{}, err
	}
	if v, ok := e.vms[name]; ok && len(gitHostsOf(st)) > 0 {
		if gerr := pushGitHosts(v, st); gerr != nil {
			record(e.log, "vault.git", name, gerr, map[string]string{"event": "git hosts sent to the vault"})
		}
	}
	list, _ := vault.List()
	e.writeActiveGit(list)
	if has(providersOrNil(name), "kube-context") {
		go e.refreshContexts(name) // the cluster list, fresh from the vault
	}
	e.noteGitIdentity(name)
	if refreshIdentityOnUnlock {
		go e.refreshIdentity(name)
	}
	return until, nil
}

// lockLocked closes a vault's window and powers its VM off. Callers hold e.mu.
func (e *engine) lockLocked(name, actor, reason string) error {
	e.stopVM(name)
	err := vault.Lock(name)
	recordAs(e.log, actor, "vault.lock", name, err, map[string]string{"reason": reason})
	return err
}
