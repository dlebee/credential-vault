package main

// The engine: the app runs `cv engine` once and talks to it with one JSON
// object per line on stdin/stdout. Requests are handled concurrently; each
// response carries its request's id. Commands run in a vault stream their
// output as {"id", "event": "line", "line"} messages before the final
// response. Secrets (the recovery phrase) only cross this private pipe
// between the app and its own engine, never argv or disk.

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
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
	ID        int       `json:"id"`
	Op        string    `json:"op"`
	Vault     string    `json:"vault,omitempty"`
	Providers []string  `json:"providers,omitempty"`
	Minutes   int       `json:"minutes,omitempty"`
	Answers   []string  `json:"answers,omitempty"`
	Phrase    string    `json:"phrase,omitempty"`
	Argv      []string  `json:"argv,omitempty"`
	Hosts     []string  `json:"hosts,omitempty"`
	Content   string    `json:"content,omitempty"` // kubeconfig to import
	MemoryMB  int       `json:"memoryMB,omitempty"`
	CPUs      int       `json:"cpus,omitempty"`
	Provider  string    `json:"provider,omitempty"` // cluster-sources: only this cloud plugin
	Clusters  []cluster `json:"clusters,omitempty"` // cluster-add: the picks
	Context   string    `json:"context,omitempty"`  // cluster-remove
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
}

type response struct {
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
}

// pluginInfo is one plugin in the app's catalog, with the hosts it adds.
type pluginInfo struct {
	ID    string        `json:"id"`
	Rules []runner.Rule `json:"rules"`
}

// catalogOrder is the order plugins appear in, as tabs and in the catalog.
var catalogOrder = []string{"azure-cli", "kube-context", "github-cli", "git", "digitalocean"}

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
}

func refused(argv []string) bool {
	joined := " " + strings.Join(argv, " ") + " "
	for _, d := range deniedCommands {
		if strings.Contains(joined, " "+strings.Join(d, " ")+" ") {
			return true
		}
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

	pendingPhrase string
	pendingCheck  []int
}

func runEngine(in io.Reader, out io.Writer, log audit.Log, start runner.Starter) {
	e := &engine{log: log, start: start, enc: json.NewEncoder(out), vms: map[string]runner.Vault{},
		kube: map[string]*kubeServer{}, kctx: map[string][]string{}, agents: map[string]net.Listener{}}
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
	stop := make(chan struct{})
	go e.watchWindows(stop)
	go e.serveShells(stop)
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
	e.mu.Lock()
	for name, v := range e.vms {
		v.Stop()
		vault.Lock(name)
	}
	e.vms = map[string]runner.Vault{}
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
			if v, ok := e.vms[s.Name]; ok && !s.Open() {
				v.Stop()
				delete(e.vms, s.Name)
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
	list, _ := vault.List()
	for _, s := range list {
		if s.Name == name {
			v.SetAllow(append(append(runner.AllowFor(s.Providers), s.Approved...), testExtraAllow...))
		}
	}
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
	list, _ := vault.List()
	var rules []string
	for _, s := range list {
		if s.Name == name {
			rules = append(append(runner.AllowFor(s.Providers), s.Approved...), testExtraAllow...)
		}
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

// rulesWithApproved is the plugins' rules plus the addresses the owner
// approved with Touch ID (such as clusters from the vault's kubeconfig).
func rulesWithApproved(providers, approved []string) []runner.Rule {
	rules := runner.RulesFor(providers)
	for _, h := range approved {
		rules = append(rules, runner.Rule{Host: h, Reason: "cluster in this vault's kubeconfig, approved by you", From: "Kubernetes"})
	}
	return rules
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
		out = nil // no kubeconfig yet
	}
	e.mu.Lock()
	e.kctx[name] = out
	e.syncKube()
	e.mu.Unlock()
	return out, nil
}

func (e *engine) stopVM(name string) {
	if v, ok := e.vms[name]; ok {
		v.Stop()
		delete(e.vms, name)
	}
}

func (e *engine) handle(req request) response {
	switch req.Op {
	case "run", "azure-login", "azure-account", "github-login", "github-status", "do-account":
		return e.runIn(req) // long-running: doesn't hold the state lock
	case "git-keys", "git-keygen":
		return e.gitOp(req)
	case "cluster-sources":
		return e.clusterSources(req)
	case "cluster-add":
		return e.clusterAdd(req)
	case "cluster-remove":
		return e.clusterRemove(req)
	case "kube-import":
		e.mu.Lock()
		v, ok := e.vms[req.Vault]
		e.mu.Unlock()
		if !ok {
			return response{ID: req.ID, Error: errLocked.Error(), Kind: "locked"}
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
		return response{ID: req.ID, OK: true, Contexts: ctxs, Kubeconfig: KubeconfigPath()}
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
		return response{ID: req.ID, OK: true, Contexts: ctxs, Kubeconfig: KubeconfigPath(), Pending: pending}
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
			vi := vaultInfo{Name: s.Name, Providers: s.Providers, Open: s.Open(), Window: int(s.Window.Minutes()), Running: running, Rules: rulesWithApproved(s.Providers, s.Approved),
				MemoryMB: orDefault(s.MemoryMB, 1024), CPUs: orDefault(s.CPUs, 2)}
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
		name := req.Vault
		var allow []string
		var memMB, cpus int
		if list, err := vault.List(); err == nil {
			for _, s := range list {
				if s.Name == name {
					allow = append(runner.AllowFor(s.Providers), s.Approved...)
					memMB, cpus = s.MemoryMB, s.CPUs
				}
			}
		}
		t0 := time.Now()
		until, err := vault.UnlockAndUse(name, time.Duration(req.Minutes)*time.Minute, appRequester, func(diskKey []byte) error {
			if _, running := e.vms[name]; running {
				return nil // already running: Touch ID only extends the window
			}
			v, err := e.start(runner.Spec{Name: name, DataDisk: vault.DataDisk(name), Allow: append(allow, testExtraAllow...),
				MemoryMB: memMB, CPUs: cpus,
				OnEgress: func(g runner.Egress) { e.recordEgress(name, g) },
				OnCommand: func(cmd string) {
					if g, ok := strings.CutPrefix(cmd, "[git-audit] "); ok {
						record(e.log, "vault.git", name, nil, map[string]string{"event": g})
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
		d := map[string]string{}
		if err == nil {
			d["until"] = until.Format(time.RFC3339)
			d["boot"] = time.Since(t0).Round(time.Millisecond).String()
		}
		record(e.log, "vault.unlock", name, err, d)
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
		record(e.log, "vault.settings", req.Vault, err, map[string]string{"window": fmt.Sprintf("%d minutes", req.Minutes)})
		if err != nil {
			return fail(err)
		}
		res.OK = true

	case "lock":
		e.stopVM(req.Vault)
		err := vault.Lock(req.Vault)
		record(e.log, "vault.lock", req.Vault, err, map[string]string{"reason": "locked by you; vault powered off"})
		if err != nil {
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
		e.syncKube()
		os.Remove(KubeconfigPath())
		res.OK = true

	case "catalog":
		for _, id := range catalogOrder {
			if vault.Providers[id] {
				res.Catalog = append(res.Catalog, pluginInfo{ID: id, Rules: append([]runner.Rule{}, runner.RulesFor([]string{id})...)})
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
		e.send(response{ID: req.ID, Event: "line", Line: l})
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
	case errors.Is(err, vault.ErrWrongPhrase):
		return "wrong-phrase"
	case errors.Is(err, errLocked):
		return "locked"
	case errors.Is(err, errRefused):
		return "refused"
	}
	return "error"
}
