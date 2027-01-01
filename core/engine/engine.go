// Package engine wires vaults, plugins, channels, egress, and the guest
// agent into one process. The real app and the tests construct it the
// same way; tests pass fakes for the ports.
package engine

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/channels"
	"github.com/dlebee/credential-vault/core/control"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/exports"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/fido2"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/core/ports/passkey"
	"github.com/dlebee/credential-vault/core/ports/prompt"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/secretbridge"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/core/wasmhost"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	eventBuffer  = 64
	logRing      = 256
	storeFileCap = 256 << 10
	// agentSafety is a failure guard only. waitAgent returns as soon as the
	// guest agent answers; this bound stops a hung boot.
	agentSafety = 30 * time.Second
	secretMax   = 64 << 10
)

// DialContext opens an upstream connection. Same shape as net.Dialer.DialContext.
type DialContext func(ctx context.Context, network, address string) (net.Conn, error)

// Config is everything New needs. Ports are required except Clock, Arch,
// Releases, Sources, and DaemonFile.
type Config struct {
	// Root is the absolute data directory. The app uses ~/.cv.
	Root string
	// Approver is Touch ID for KeepOpen, Destroy, install, and rules.
	Approver biometric.Approver
	// TouchID reports, without a prompt, whether Touch ID can be used now.
	// Optional: nil reports Unknown and setup is not held back.
	TouchID biometric.Checker
	// Sealer unwraps the master key on Unlock.
	Sealer sealer.Sealer
	// Passkey is the platform passkey provider for the iPhone passkey unlock
	// method; PasskeyRP is the relying party domain this build registers
	// passkeys for. Nil or empty keeps the method off.
	Passkey   passkey.Passkey
	PasskeyRP string
	// SecurityKeys talks to FIDO2 security keys (YubiKey and others) for the
	// security-key unlock method. Nil keeps the method off. SecurityKeyPIN
	// asks for a key's PIN, only for a key that has one; nil uses the Prompt's
	// native PIN window when it has one, and otherwise refuses such keys
	// (they are reported as not approved).
	SecurityKeys   fido2.Token
	SecurityKeyPIN fido2.PINFunc
	// MacPassword makes the keys of the Mac password unlock method (the
	// native sealer; they are used through Sealer). Nil keeps the method
	// off. Anyone who knows the login password can then meet a rule it is
	// in, for every vault.
	MacPassword sealer.PasswordKeys
	// Hypervisor creates vault VMs.
	Hypervisor vm.Hypervisor
	// Releases updates a plugin installed from a repository. Nil is allowed
	// when every plugin comes from a folder.
	Releases releases.Source
	// Sources resolves tool ranges. Nil uses the public tool sites.
	Sources *toolsrc.Resolver
	// Prompt shows the native secure prompt for askSecret and the
	// recovery-code sheet. The recovery code never crosses the UI bridge.
	Prompt prompt.Prompter
	// LoginBox is the throwaway login box. When it is installed, the
	// secure prompt offers it for tokens a plugin says where to create.
	// Nil never offers it.
	LoginBox loginbox.Box
	// SecretBridge reads a secret from the person's password manager when
	// they give a reference to it in the secure prompt instead of the
	// secret. Nil takes everything typed there as the secret itself.
	SecretBridge secretbridge.Bridge
	// DialContext is the egress dialer. Required. Tests pass the fake internet.
	DialContext DialContext
	// Resolver looks up CONNECT names. Required. Tests return a public IP.
	Resolver egress.Resolver
	// Clock is the vaults clock. Nil uses vaults.WallClock.
	Clock vaults.Clock
	// Arch is the vault CPU, "arm64" or "amd64". Empty uses runtime.GOARCH.
	Arch string
	// Helper is the absolute path of the app's command-line helper, passed to
	// every plugin in start. Empty when there is none (tests, or before the
	// macOS app exists).
	Helper string
	// Home and AsUser are for an app that runs under an account of its own
	// (Windows): Home is the person's home folder, and AsUser runs f with the
	// person's rights, on the calling goroutine. Everything the app does in
	// that folder goes through AsUser. Nil means the app runs as the person.
	Home   func() (string, error)
	AsUser func(f func() error) error
	// AzPath puts the app's az first on the system PATH, which takes an
	// administrator (Windows). It does nothing when that is done already.
	AzPath func(ctx context.Context) error
	// WranglerEnv sets the person's CLOUDFLARE_API_BASE_URL and
	// CLOUDFLARE_API_TOKEN (Windows). Empty values take the app's out again.
	WranglerEnv func(ctx context.Context, base, token string) error
	// AgentPipe opens or closes the named pipe name, for the person alone, in
	// front of an SSH agent's socket. Windows' ssh reaches an agent only
	// through a pipe. Nil means ssh uses the socket.
	AgentPipe func(name, socket string, open bool) error
	// SystemSSH is Windows' own ssh, with forward slashes, for a git that
	// brings another one. Empty when it is not there.
	SystemSSH string
	// DaemonFile, when set, replaces the daemon binary pushed into the vault.
	// Tests pass a host-built daemon. The real app leaves this nil and pushes
	// the linux asset the installer stored.
	DaemonFile func(plugin, daemon, installedPath string) (string, error)
	// MaxUnlock caps every vault window. Zero uses vaults.DefaultMaxUnlock.
	MaxUnlock time.Duration
	// ReminderLead is how long before lock the reminder fires. Zero uses
	// vaults.DefaultReminderLead. A later SetUnlockLimits call may turn it off.
	ReminderLead time.Duration
	// BundledPlugins is the folder of plugins built into a dev build of
	// the app (Resources/dev-plugins). An installed file that differs from
	// its record but equals the bundled build's file is accepted and
	// recorded, because dev builds refresh installed plugins from it.
	// Empty in release builds.
	BundledPlugins string
	// AppVersion is the running app's release, such as 0.9.0. A plugin
	// release whose minApp is newer is refused at install and update.
	// Empty or "dev" (development builds and tests) skips that check.
	AppVersion string
}

// Engine is the running app core. Do not copy it.
type Engine struct {
	// flowCancel cancels the add-method or setup flow in progress.
	flowMu     sync.Mutex
	flowCancel context.CancelFunc
	flowGo     chan struct{}
	// keyTokens holds the security key's PIN/UV auth tokens in memory; they are
	// wiped when a vault locks and when one is destroyed.
	keyTokens fido2.Clearer
	root      string
	arch      string
	approver  biometric.Approver
	// baseApprover is the vault manager's approver: the installation's
	// unlock rule, or Touch ID before the rule format. approver asks it
	// too, but unwraps the master key instead while the state key is not
	// in memory (core/statemac).
	baseApprover biometric.Approver
	touchID      biometric.Checker
	macPw        sealer.PasswordKeys
	keys         *statemac.Keyring
	bundled      string
	hyper        vm.Hypervisor
	prompt       prompt.Prompter
	box          loginbox.Box
	// secrets is the password manager the secure prompt takes references
	// to. Nil when there is none.
	secrets       secretbridge.Bridge
	daemonFile    func(plugin, daemon, installedPath string) (string, error)
	helper        string
	home          func() (string, error)
	asUser        func(func() error) error
	azPath        func(context.Context) error
	wranglerEnv   func(ctx context.Context, base, token string) error
	switchMu      sync.Mutex // carrying over the switches of an earlier version
	moved         map[string]bool
	toolMu        sync.Mutex    // git's, kubectl's and wrangler's settings (follow.go)
	followDue     chan struct{} // nil without the worker, as in some tests
	uses          []ToolUse     // as last told (follow.go)
	router        wranglerRouter
	sshMu         sync.Mutex // ssh's settings and the records of its switch
	agentPipe     func(name, socket string, open bool) error
	systemSSH     string
	kevasoMu      sync.Mutex                  // kvo's contexts and the records of its switch
	kevasoOffs    map[string]bool             // vaults it was switched off for since the app started
	kevasoAdminMu sync.Mutex                  // kvoadm's files and its switch
	kevasoAdminOn map[string][]kevasoAdminUse // what it was approved for since each vault opened
	kevasoUntold  map[string]bool             // vaults whose Kevaso Admin did not take the last word on it
	clock         vaults.Clock
	sources       *toolsrc.Resolver

	vaults    *vaults.Manager
	rules     *rules.Store
	installer *installer.Installer
	// folderCheck says whether installing from a folder is on (SetFolderCheck).
	folderCheck func(context.Context) error
	exports     *exports.Store
	channels    *channels.Service
	egress      *egress.Proxy

	mu   sync.Mutex
	open map[string]*session
	// starting holds vaults whose unlock is under way (Touch ID or VM
	// boot). A second unlock of the same vault returns at once.
	starting map[string]*unlockRun
	// shells holds each vault's open shells by id.
	shells   map[string]map[string]*Shell
	shellSeq int
	events   chan Event
	logs     []LogLine
	closed   bool
	cancel   context.CancelFunc
	// stopWatch ends the reading of vault events alone.
	stopWatch context.CancelFunc
	// closing holds, per vault, a channel that is closed when the teardown
	// under way has finished.
	closing map[string]chan struct{}
	gen     map[string]uint64
	// ruleTimers holds, per vault, the next look at rules that end.
	ruleTimers map[string]vaults.Timer
	// refresh lists vaults whose rules are refreshed from their checked
	// manifests at the next unlock (dev builds, see RefreshRules).
	refresh map[string]bool
	// urls remembers which body each downloaded URL gave during this run.
	urls         urlMemo
	urlNotesOnce sync.Once
	// portWarn holds, per vault and plugin, the warnings for loopback
	// ports another program held when the app started (see portWarnings).
	portWarn map[string]map[string][]string
	// toolRecordNoted lists vaults whose record of installed tools was
	// already reported as set aside during this run.
	toolRecordNoted map[string]bool
}

type session struct {
	machine vm.Machine
	control *control.Router
	plugins map[string]*pluginRun
	cancel  context.CancelFunc
	ln      net.Listener
	// started is when the vault's machine finished starting.
	started time.Time
	// startErrs is the last start error of plugins that did not start.
	startErrs map[string]string
	// starting lists plugins being started (at unlock, install or
	// update), so the task manager says "starting", not "stopped".
	starting map[string]bool
}

type pluginRun struct {
	// mu is held by whoever is calling plugin.wasm.
	mu callLock
	// asks ends what the plugin waits on through the app: a person at a
	// prompt, an approval, a daemon's answer. It ends first when the vault
	// locks, so a call that is under way can return.
	asks    context.Context
	endAsks context.CancelFunc
	// ctx ends every call into plugin.wasm, running or waiting.
	ctx  context.Context
	kill context.CancelFunc
	// noteSlots bounds the daemon notes being handled at once.
	noteSlots chan struct{}
	noteDrops atomic.Int64
	// eventGate and callGate bound the audit entries the plugin and its
	// daemons can cause.
	eventGate auditGate
	callGate  auditGate
	// link is the sign-in with Kevaso Admin that is under way (kevasolink.go).
	link atomic.Pointer[kevasoLinkStarted]
	// ssh is Kevaso Admin's sign-in that is under way (kevasossh.go).
	// lastSSH is the last one, also after it is over.
	ssh      atomic.Pointer[kevasoSSHStarted]
	lastSSH  atomic.Pointer[kevasoSSHStarted]
	wasm     *wasmhost.Plugin
	manifest *manifest.Manifest
	record   installer.Record
	// channels are the channel addresses the app gave this plugin at start.
	channels map[string]protocol.Channel
	pending  []pendingExport
	notes    []protocol.Notification
	// stopped is set once stop ran during a lock.
	stopped bool
	// started is when plugin.wasm was loaded and started.
	started time.Time
	// rawGitExport is set when the Git plugin sent git config text, which
	// this app refuses: that Git predates gitConfig and must be updated.
	rawGitExport atomic.Bool
	// az is what the app keeps for the Azure CLI plugin (azserve.go).
	az azFollow
}

// pendingExport is a per-vault file written while plugin.wasm was inside a
// host call. Shared merge runs after that call returns.
type pendingExport struct {
	name string
	body []byte
}

// New wires the core packages under cfg.Root.
func New(cfg Config) (*Engine, error) {
	if cfg.Root == "" || !filepath.IsAbs(cfg.Root) {
		return nil, errors.New("engine: root must be an absolute path")
	}
	if cfg.Approver == nil {
		return nil, errors.New("engine: nil approver")
	}
	if cfg.Sealer == nil {
		return nil, errors.New("engine: nil sealer")
	}
	if cfg.Hypervisor == nil {
		return nil, errors.New("engine: nil hypervisor")
	}
	if cfg.Prompt == nil {
		return nil, errors.New("engine: nil prompt")
	}
	if cfg.DialContext == nil {
		return nil, errors.New("engine: nil dialer")
	}
	if cfg.Resolver == nil {
		return nil, errors.New("engine: nil resolver")
	}
	arch := cfg.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch != "arm64" && arch != "amd64" {
		return nil, fmt.Errorf("engine: arch %q is not arm64 or amd64", arch)
	}
	clock := cfg.Clock
	if clock == nil {
		clock = vaults.WallClock
	}
	if err := os.MkdirAll(cfg.Root, 0o700); err != nil {
		return nil, fmt.Errorf("engine: root: %w", err)
	}

	keys := statemac.New()
	e := &Engine{
		root:         cfg.Root,
		home:         cfg.Home,
		asUser:       cfg.AsUser,
		azPath:       cfg.AzPath,
		wranglerEnv:  cfg.WranglerEnv,
		agentPipe:    cfg.AgentPipe,
		systemSSH:    cfg.SystemSSH,
		arch:         arch,
		approver:     keys.Approver(cfg.Approver),
		baseApprover: cfg.Approver,
		touchID:      cfg.TouchID,
		macPw:        cfg.MacPassword,
		keys:         keys,
		bundled:      cfg.BundledPlugins,
		refresh:      map[string]bool{},
		hyper:        cfg.Hypervisor,
		prompt:       cfg.Prompt,
		box:          cfg.LoginBox,
		secrets:      cfg.SecretBridge,
		daemonFile:   cfg.DaemonFile,
		helper:       cfg.Helper,
		clock:        clock,
		sources:      cfg.Sources,
		open:         map[string]*session{},
		closing:      map[string]chan struct{}{},
		starting:     map[string]*unlockRun{},
		events:       make(chan Event, eventBuffer),
		gen:          map[string]uint64{},
		ruleTimers:   map[string]vaults.Timer{},
	}
	if c, ok := cfg.SecurityKeys.(fido2.Clearer); ok {
		e.keyTokens = c
	}

	// Against the public sites, tool downloads go through the engine's
	// client: progress events and the download cache. A test resolver
	// (base URLs or its own client set) is left as it is.
	if e.liveInstall() {
		src := toolsrc.Resolver{}
		if cfg.Sources != nil {
			src = *cfg.Sources
		}
		if src.Client == nil {
			src.Client = e.httpClient()
			e.sources = &src
			cfg.Sources = &src
		}
	}

	mgr, err := vaults.Open(vaults.Config{
		Root:           cfg.Root,
		Sealer:         cfg.Sealer,
		Passkey:        cfg.Passkey,
		PasskeyRP:      cfg.PasskeyRP,
		SecurityKeys:   cfg.SecurityKeys,
		SecurityKeyPIN: securityKeyPIN(cfg),
		MacPassword:    cfg.MacPassword,
		TouchID:        cfg.TouchID,
		// Touch ID approves until the installation uses the unlock rule.
		Approver:        e.approver,
		ApprovalConfirm: approvalConfirm(cfg.Prompt),
		Keys:            keys,
		Clock:           clock,
		MaxUnlock:       cfg.MaxUnlock,
		ReminderLead:    cfg.ReminderLead,
	})
	if err != nil {
		return nil, err
	}
	e.vaults = mgr
	// From here every approval goes through the installation's unlock
	// rule (core/vaults approve.go): the methods the person chose, not
	// Touch ID alone. The state-key wrapper still loads the state key when
	// it is not in memory.
	e.baseApprover = mgr.Approver()
	e.approver = keys.Approver(e.baseApprover)
	keys.SetReporter(e.reportRefusal)

	logFn := func(vault string) (*audit.Log, error) { return mgr.Log(vault) }

	ruleOpts := []rules.Option{rules.WithClock(clock.Now), rules.WithKeys(keys), rules.WithApproverName(e.approverName)}
	// A plugin's long address list is shown in the app's own window
	// before one Touch ID, when the prompter can show it.
	if r, ok := cfg.Prompt.(prompt.HostReviewer); ok && r != nil {
		ruleOpts = append(ruleOpts, rules.WithReviewer(r))
	}
	rs, err := rules.Open(filepath.Join(cfg.Root, "rules"), e.approver, logFn, ruleOpts...)
	if err != nil {
		return nil, err
	}
	e.rules = rs

	ins, err := installer.Open(installer.Config{
		Root:       cfg.Root,
		Approver:   e.approver,
		Keys:       keys,
		Rules:      rs,
		Logs:       logFn,
		Arch:       arch,
		Sources:    cfg.Sources,
		Releases:   cfg.Releases,
		Clock:      clock.Now,
		AppVersion: cfg.AppVersion,
		FolderAllowed: func(ctx context.Context) error {
			return e.folderAllowed(ctx, cfg.AppVersion)
		},
	})
	if err != nil {
		return nil, err
	}
	e.installer = ins

	ex, err := exports.Open(filepath.Join(cfg.Root, "exports"))
	if err != nil {
		return nil, err
	}
	e.followDue = make(chan struct{}, 1)
	ex.OnChange(func(string) { e.followSoon() })
	e.exports = ex

	ch, err := channels.Open(cfg.Root)
	if err != nil {
		return nil, err
	}
	e.channels = ch

	px, err := egress.New(rs, logFn,
		egress.WithDialContext(egress.DialContext(cfg.DialContext)),
		egress.WithResolver(cfg.Resolver),
		egress.WithClock(clock.Now),
		egress.WithAfterFunc(func(d time.Duration, f func()) func() bool {
			t := clock.AfterFunc(d, f)
			return t.Stop
		}),
		egress.WithGeneration(func(vault string) (uint64, error) {
			e.mu.Lock()
			defer e.mu.Unlock()
			return e.gen[vault], nil
		}),
	)
	if err != nil {
		return nil, err
	}
	e.egress = px

	ctx, cancel := context.WithCancel(context.Background())
	e.cancel = cancel
	// The app did not get to lock these: it crashed, or the computer stopped.
	for _, v := range e.kevasoAdminVaults() {
		e.kevasoAdminLocked(v)
	}
	wctx, stopWatch := context.WithCancel(ctx)
	e.stopWatch = stopWatch
	go e.watchVaults(wctx)
	go e.reconcileLoop(ctx)
	e.follow() // the vaults may have been open when the app stopped
	if e.wranglerListen() != nil {
		e.appendLog(LogLine{Plugin: wranglerPlugin, Level: "warn", Message: "the address for wrangler could not be opened"})
	}
	go e.followLoop(ctx.Done())
	e.holdPorts()
	return e, nil
}

// holdPorts binds the loopback ports and sockets of every installed plugin
// while its vault is still locked, as they stay bound after a lock: the
// person's tools keep connecting to those addresses, so no other program
// may take one between the app's start and the first unlock. Nothing is
// served on them: a plugin is served once it has started in an open vault,
// from its checked files. Nothing here is fatal: a port that cannot be
// bound now is tried again when the vault opens, and the vault's activity
// log says so.
//
// The manifests are read before any unlock, so they cannot be checked
// against the installed record yet. One that names another plugin than its
// folder's is skipped: it could only replace that plugin's listeners.
func (e *Engine) holdPorts() {
	list, err := e.vaults.List()
	if err != nil {
		return
	}
	for _, v := range list {
		recs, err := e.installer.Installed(v.Name)
		if err != nil || len(recs) == 0 {
			continue
		}
		log, logErr := e.logFor(v.Name)
		if logErr == nil {
			_ = e.channels.SetAuditor(v.Name, log)
		}
		_ = e.channels.SetLocked(v.Name, true)
		for _, rec := range recs {
			m, err := e.loadManifest(v.Name, rec.ID, rec.Version)
			if err != nil || m == nil {
				continue
			}
			if m.ID != rec.ID {
				e.appendLog(LogLine{Vault: v.Name, Plugin: rec.ID, Level: "warn", Message: "ports not held while locked: the installed cvplugin.yaml is for another plugin"})
				continue
			}
			if _, err := e.channels.Hold(v.Name, m); err != nil {
				msg := err.Error()
				if len(msg) > 300 {
					msg = msg[:300]
				}
				e.appendLog(LogLine{Vault: v.Name, Plugin: rec.ID, Level: "warn", Message: "ports not held while locked: " + msg})
				e.setPortWarnings(v.Name, rec.ID, e.heldByOthers(v.Name, rec, m))
				if logErr == nil {
					_, _ = log.Append(audit.Entry{Vault: v.Name, Plugin: rec.ID, Kind: KindPortsNotHeld, Fields: map[string]string{"error": msg}})
				}
			}
		}
	}
}

// heldByOthers says, for each loopback port of plugin m that is recorded
// for vault and that this app could not bind, that another program holds
// it. It is called when binding the plugin's ports failed, so none of
// them is bound by the app itself.
func (e *Engine) heldByOthers(vault string, rec installer.Record, m *manifest.Manifest) []string {
	name := promptName(rec.Name)
	if name == "" {
		name = rec.ID
	}
	var out []string
	for _, daemon := range m.Daemons {
		for ch, spec := range daemon.Channels {
			if spec.Type != manifest.ChannelTCP {
				continue
			}
			raw, err := os.ReadFile(filepath.Join(e.root, "channels", vault, rec.ID, ch, "port"))
			if err != nil {
				continue
			}
			port, err := strconv.Atoi(strings.TrimSpace(string(raw)))
			if err != nil || port < 1 || port > 65535 {
				continue
			}
			ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)))
			if err == nil {
				_ = ln.Close()
				continue
			}
			out = append(out, fmt.Sprintf("Port %d (%s) is held by another program. Tools using it are not talking to this vault.", port, name))
		}
	}
	sort.Strings(out)
	return out
}

// setPortWarnings replaces the port warnings of one plugin of vault; none
// clears them.
func (e *Engine) setPortWarnings(vault, plugin string, warnings []string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if len(warnings) == 0 {
		delete(e.portWarn[vault], plugin)
		return
	}
	if e.portWarn == nil {
		e.portWarn = map[string]map[string][]string{}
	}
	if e.portWarn[vault] == nil {
		e.portWarn[vault] = map[string][]string{}
	}
	e.portWarn[vault][plugin] = warnings
}

// portWarnings lists vault's port warnings, sorted. A warning stays until
// its plugin's ports are bound (the plugin starts) or the plugin is gone.
func (e *Engine) portWarnings(vault string) []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	var out []string
	for _, w := range e.portWarn[vault] {
		out = append(out, w...)
	}
	sort.Strings(out)
	return out
}

// KindPortsNotHeld is the audit kind written when a plugin's loopback
// ports could not be bound at the app's start (another program has one).
const KindPortsNotHeld = "plugin.ports.not-held"

// Close stops every open vault and the egress proxy.
func (e *Engine) Close() error {
	if e == nil {
		return errors.New("engine: nil engine")
	}
	e.mu.Lock()
	if e.closed {
		e.mu.Unlock()
		return nil
	}
	e.closed = true
	for _, t := range e.ruleTimers {
		t.Stop()
	}
	names := make([]string, 0, len(e.open))
	for name := range e.open {
		names = append(names, name)
	}
	e.mu.Unlock()
	if e.cancel != nil {
		e.cancel()
	}
	var first error
	for _, name := range names {
		if err := e.Lock(name); err != nil && first == nil {
			first = err
		}
	}
	e.follow() // every vault is locked now
	e.wranglerClose()
	if e.channels != nil {
		if err := e.channels.Close(); err != nil && first == nil {
			first = err
		}
	}
	if e.egress != nil {
		if err := e.egress.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

func (e *Engine) bump(vault string) {
	e.mu.Lock()
	e.gen[vault]++
	e.mu.Unlock()
}

func (e *Engine) logFor(vault string) (*audit.Log, error) {
	return e.vaults.Log(vault)
}

func (e *Engine) pluginDir(vault, id, version string) string {
	return filepath.Join(e.root, "plugins", vault, id, version)
}

func (e *Engine) diskPath(vault string) string {
	return filepath.Join(e.root, "vaults", vault, "disk.img")
}

func (e *Engine) loadManifest(vault, id, version string) (*manifest.Manifest, error) {
	raw, err := os.ReadFile(filepath.Join(e.pluginDir(vault, id, version), "cvplugin.yaml"))
	if err != nil {
		return nil, err
	}
	return manifest.Parse(raw)
}

// securityKeyPIN is the PIN function security keys use: the one given, or
// else the native secure prompt's PIN window when the prompt has one.
func securityKeyPIN(cfg Config) fido2.PINFunc {
	if cfg.SecurityKeyPIN != nil || cfg.SecurityKeys == nil {
		return cfg.SecurityKeyPIN
	}
	if a, ok := cfg.Prompt.(prompt.PINAsker); ok {
		return pinFromPrompt(a)
	}
	return nil
}

// Approver is the approver every part of the app uses: the installation's
// unlock rule (Touch ID before the rule format), with the state key loaded
// when it is not in memory.
func (e *Engine) Approver() biometric.Approver {
	if e == nil {
		return nil
	}
	return e.approver
}
