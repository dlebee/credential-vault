package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/dlebee/credential-vault/core/ports/waiting"
	"sort"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/loginbox"
	"github.com/dlebee/credential-vault/core/ports/prompt"
)

// Clock is the time source for activity ticks. Nil uses the wall clock.
type Clock interface {
	Now() time.Time
}

type wallClock struct{}

func (wallClock) Now() time.Time { return time.Now() }

// Config is everything [New] needs.
type Config struct {
	// Core is the engine. Required.
	Core Core
	// Settings stores general, buddy, and catalog preferences.
	// Nil uses an in-memory store with [DefaultSettings].
	Settings SettingsStore
	// Catalog lists official plugins. Nil uses [OfficialCatalog].
	Catalog Catalog
	// Clock stamps activity ticks. Nil uses the wall clock.
	Clock Clock
	// ActivityEvery is the activity-tick interval. Zero uses 1s.
	// A negative value disables ticks.
	ActivityEvery time.Duration
	// Pairings is the MCP pairing store. Nil makes mcp.* commands fail.
	Pairings *mcp.Pairings
	// Prompt shows the pairing code. Required when Pairings is set.
	Prompt prompt.Prompter
	// CommandWait is how long a command that does not wait on the user
	// may run. Zero uses 2 minutes. Tests may set a short value.
	CommandWait time.Duration
	// LoginBox is the throwaway login box. Nil makes loginbox.open fail
	// and loginbox.state report it unavailable.
	LoginBox loginbox.Box
	// BoxImage downloads the login box's image on first use. Nil means the
	// image comes from elsewhere (a dev build's local image).
	BoxImage BoxImage
	// ClaudeCode adds a pairing to Claude Code. Nil makes
	// mcp.addClaudeCode fail; mcp.state still lists the command.
	ClaudeCode ClaudeCodeAdder
	// ClaudeCodeCommand is the command a person pastes to add a pairing
	// by hand. Nil leaves it out of mcp.state.
	ClaudeCodeCommand func(tokenFile string) string
	// ClaudeDesktop installs the Claude Desktop extension. Nil makes
	// mcp.installClaudeDesktop fail.
	ClaudeDesktop ClaudeDesktopInstaller
	// FileLimit, when set, reads and raises macOS's open-file limit for
	// new processes (launchd's maxfiles), which Apple's VM process uses.
	FileLimit FileLimiter
}

// FileLimitState is macOS's open-file limit for new processes.
type FileLimitState struct {
	// Soft is launchd's soft maxfiles: what each new process, Apple's VM
	// process included, may open. macOS's default is 256.
	Soft int `json:"soft"`
	// Hard is launchd's hard maxfiles ("unlimited" on macOS).
	Hard string `json:"hard"`
	// Always is true when the app's LaunchDaemon sets the limit at boot.
	Always bool `json:"always"`
	// Recommended is the soft limit the app suggests.
	Recommended int `json:"recommended"`
	// Default is macOS's default soft limit.
	Default int `json:"default"`
}

// FileLimiter raises or restores macOS's open-file limit. Set and Restore
// ask for an administrator password through macOS's own prompt.
type FileLimiter interface {
	State() (FileLimitState, error)
	// Set raises the soft limit to n; always also sets it at every boot.
	Set(ctx context.Context, n int, always bool) error
	// Restore puts back the limit from before Set and removes the boot
	// setting.
	Restore(ctx context.Context) error
}

// ClaudeDesktopInstaller hands the app's extension to Claude Desktop.
type ClaudeDesktopInstaller interface {
	Install(ctx context.Context) error
	// Installed reports whether Claude Desktop has this app's extension.
	Installed() bool
}

// ClaudeCodeAdder adds the app's MCP server to Claude Code for one
// pairing's code file.
type ClaudeCodeAdder interface {
	Add(ctx context.Context, tokenFile string) error
	// Installed reports whether Claude Code's credential-vault server
	// already uses this pairing's code file.
	Installed(tokenFile string) bool
}

// Bridge dispatches cv.ui.v1 commands onto a [Core] and pushes events.
type Bridge struct {
	core      Core
	settings  SettingsStore
	catalog   Catalog
	clock     Clock
	every     time.Duration
	pairs     *mcp.Pairings
	prompt    prompt.Prompter
	wait      time.Duration
	box       loginbox.Box
	boxImage  BoxImage
	claude    ClaudeCodeAdder
	claudeCmd func(string) string
	desktop   ClaudeDesktopInstaller
	limits    FileLimiter

	mu    sync.Mutex
	tr    Transport
	plans map[string]installer.InstallPlan
	// shown are updates the page was told about and may still apply.
	shown map[string]shownUpdate
	// batch is the list of updates plugin.updateAll last showed.
	batch  shownBatch
	shells map[string]*engine.Shell
	closed bool
	cancel context.CancelFunc
	// boxOpen is what the open login box is for; boxGen counts boxes.
	boxOpen *boxState
	boxGen  uint64
	boxGet  boxGet
	jobs    chan []byte

	// updating is every plugin.update being run, by vault/plugin; newest is
	// the newest release last read of each plugin, by repository and path.
	umu      sync.Mutex
	updating map[string]bool
	newest   map[string]newestRelease

	// inflight is every command being run, by request id, with the timer
	// that cancels it after wait. A prompt to the person stops the timers
	// (waiting.Notify) and tells the page to stop its own.
	fmu      sync.Mutex
	inflight map[string]*inflight
	unsub    func()
}

type inflight struct {
	timer    *time.Timer
	signaled bool
}

// New wires a bridge. Call [Bridge.Attach] to start receiving.
func New(cfg Config) (*Bridge, error) {
	if cfg.Core == nil {
		return nil, errors.New("bridge: nil core")
	}
	settings := cfg.Settings
	if settings == nil {
		settings = NewMemorySettings()
	}
	catalog := cfg.Catalog
	if catalog == nil {
		catalog = OfficialCatalog{}
	}
	clock := cfg.Clock
	if clock == nil {
		clock = wallClock{}
	}
	every := cfg.ActivityEvery
	if every == 0 {
		every = time.Second
	}
	wait := cfg.CommandWait
	if wait == 0 {
		wait = commandWait
	}
	b := &Bridge{
		core:      cfg.Core,
		settings:  settings,
		catalog:   catalog,
		clock:     clock,
		every:     every,
		claude:    cfg.ClaudeCode,
		desktop:   cfg.ClaudeDesktop,
		claudeCmd: cfg.ClaudeCodeCommand,
		limits:    cfg.FileLimit,
		pairs:     cfg.Pairings,
		prompt:    cfg.Prompt,
		wait:      wait,
		box:       cfg.LoginBox,
		boxImage:  cfg.BoxImage,
		plans:     map[string]installer.InstallPlan{},
		jobs:      make(chan []byte, MaxQueued),
	}
	b.inflight = map[string]*inflight{}
	b.updating = map[string]bool{}
	b.newest = map[string]newestRelease{}
	b.unsub = waiting.Subscribe(b.onWaiting)
	for i := 0; i < MaxInFlight; i++ {
		go b.worker()
	}
	return b, nil
}

// onWaiting runs when the app is about to ask the person something. Every
// command in flight may be the one waiting on it: none of them is timed
// out any more, here or on the page (request.waiting). A command that
// never prompts keeps its limit. Lifting an unrelated command's limit is
// harmless: the app always answers it.
func (b *Bridge) onWaiting() {
	b.fmu.Lock()
	var ids []string
	for id, f := range b.inflight {
		if f.timer != nil {
			f.timer.Stop()
		}
		if !f.signaled {
			f.signaled = true
			ids = append(ids, id)
		}
	}
	b.fmu.Unlock()
	sort.Strings(ids)
	for _, id := range ids {
		b.send(Event{Event: "request.waiting", Data: map[string]any{"id": id}})
	}
}

func (b *Bridge) worker() {
	for msg := range b.jobs {
		b.handle(msg)
	}
}

// Attach binds t and starts the event pump. A second Attach replaces the transport.
func (b *Bridge) Attach(t Transport) error {
	if b == nil {
		return errors.New("bridge: nil bridge")
	}
	if t == nil {
		return errors.New("bridge: nil transport")
	}
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return errors.New("bridge: closed")
	}
	if b.cancel != nil {
		b.cancel()
	}
	b.tr = t
	ctx, cancel := context.WithCancel(context.Background())
	b.cancel = cancel
	b.mu.Unlock()
	t.SetReceive(b.Receive)
	go b.pump(ctx)
	return nil
}

// Receive handles one UI-to-app message. The transport calls this.
func (b *Bridge) Receive(msg []byte) {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed || b.jobs == nil {
		return
	}
	select {
	case b.jobs <- append([]byte(nil), msg...):
	default:
		id := peekID(msg)
		go b.send(Reply{ID: id, OK: false, Error: "too many commands"})
	}
}

// Close stops the event pump. It does not close the engine.
// Notify sends the page an event of the app's own, such as gh.changed.
func (b *Bridge) Notify(event string, data any) {
	if b == nil || event == "" {
		return
	}
	b.send(Event{Event: event, Data: data})
}

func (b *Bridge) Close() error {
	if b == nil {
		return errors.New("bridge: nil bridge")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil
	}
	b.closed = true
	if b.unsub != nil {
		b.unsub()
	}
	if b.cancel != nil {
		b.cancel()
	}
	if b.tr != nil {
		b.tr.SetReceive(nil)
	}
	if b.jobs != nil {
		close(b.jobs)
	}
	return nil
}

func (b *Bridge) handle(msg []byte) {
	id, result, err := b.dispatch(msg)
	reply := Reply{ID: id, OK: err == nil, Result: result}
	if err != nil {
		reply.OK = false
		reply.Error = userError(err)
		reply.Result = nil
		if reply.ID == "" {
			reply.ID = ""
		}
	}
	b.send(reply)
}

func (b *Bridge) dispatch(msg []byte) (string, any, error) {
	if len(msg) > MaxMessageBytes {
		return peekID(msg), nil, errTooLarge
	}
	var req Request
	if err := decodeStrict(msg, &req); err != nil {
		return req.ID, nil, err
	}
	if err := checkMsgID(req.ID); err != nil {
		return req.ID, nil, err
	}
	if err := checkCmd(req.Cmd); err != nil {
		return req.ID, nil, err
	}
	if looksSecret(req.Cmd) {
		return req.ID, nil, errf("unknown command")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := &inflight{}
	if !waitsOnUser(req.Cmd) {
		f.timer = time.AfterFunc(b.wait, cancel)
	}
	if req.ID != "" && b.inflight != nil {
		b.fmu.Lock()
		b.inflight[req.ID] = f
		b.fmu.Unlock()
		defer func() {
			b.fmu.Lock()
			delete(b.inflight, req.ID)
			b.fmu.Unlock()
		}()
	}
	defer func() {
		if f.timer != nil {
			f.timer.Stop()
		}
	}()
	result, err := b.run(ctx, req.Cmd, req.Args)
	if err == nil && changesVaultList(req.Cmd) {
		b.sendListChanged(req.Args)
	}
	return req.ID, result, err
}

// changesVaultList reports commands that add or remove vaults or the
// sign-in. The engine sends no event for these, so every window (the main
// window and the buddy) is told to reload its list.
func changesVaultList(cmd string) bool {
	switch cmd {
	case "setup.start", "setup.finish", "vault.create", "vault.destroy", "vault.destroyAll", "vault.recover":
		return true
	default:
		return false
	}
}

func (b *Bridge) sendListChanged(args json.RawMessage) {
	var a struct {
		Name  string `json:"name"`
		Vault string `json:"vault"`
	}
	_ = json.Unmarshal(args, &a)
	name := a.Vault
	if name == "" {
		name = a.Name
	}
	b.send(Event{Event: "vault.changed", Data: map[string]any{
		"vault": name,
		"state": "listed",
		"time":  timeString(b.clock.Now()),
	}})
}

func waitsOnUser(cmd string) bool {
	switch cmd {
	case "setup.start", "setup.recovery", "setup.finish",
		"vault.create", "vault.unlock", "vault.keepOpen",
		"vault.destroy", "vault.destroyAll",
		"vault.recover", "vault.newRecoveryCode", "vault.configure", "vault.setShells",
		"unlock.adopt", "unlock.add", "securitykey.add", "unlock.remove", "unlock.primary",
		"plugin.install", "plugin.remove", "plugin.update", "plugin.updateAll",
		"rules.unblock", "rules.add", "settings.catalog", "state.trust",
		"mcp.setEnabled", "mcp.pair", "mcp.reveal", "mcp.installClaudeDesktop",
		"system.setFileLimit":
		return true
	default:
		return false
	}
}

func looksSecret(cmd string) bool {
	switch cmd {
	case "askSecret", "plugin.askSecret", "secret", "vault.diskKey":
		return true
	default:
		return false
	}
}

func (b *Bridge) send(v any) {
	raw, err := json.Marshal(v)
	if err != nil {
		return
	}
	if len(raw) > MaxMessageBytes {
		raw, _ = json.Marshal(Reply{OK: false, Error: "result too large"})
	}
	b.mu.Lock()
	tr := b.tr
	b.mu.Unlock()
	if tr != nil {
		_ = tr.Send(raw)
	}
}

func (b *Bridge) pump(ctx context.Context) {
	events := b.core.Events()
	var tick *time.Ticker
	var tickC <-chan time.Time
	if b.every > 0 {
		tick = time.NewTicker(b.every)
		tickC = tick.C
		defer tick.Stop()
	}
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			b.pushEngine(ev)
		case <-tickC:
			b.pushActivity()
		}
	}
}

func (b *Bridge) pushEngine(ev engine.Event) {
	switch ev.Kind {
	case engine.EventVault:
		if ev.State != "open" && ev.State != "configured" {
			if st := b.boxFor(ev.Vault, ""); st != nil {
				b.closeBoxIf(st.gen)
			}
		}
		b.send(Event{Event: "vault.changed", Data: map[string]any{
			"vault": ev.Vault,
			"state": ev.State,
			"until": timeString(ev.Until),
			"time":  timeString(ev.Time),
		}})
	case engine.EventList:
		b.send(Event{Event: "vault.changed", Data: map[string]any{"vault": "", "state": "listed"}})
	case engine.EventInstall:
		b.send(Event{Event: "install.progress", Data: map[string]any{
			"vault":  ev.Vault,
			"plugin": ev.Plugin,
			"phase":  ev.State,
			"item":   ev.Reason,
			"done":   ev.Done,
			"total":  ev.Total,
		}})
	case engine.EventReminder:
		b.send(Event{Event: "vault.reminder", Data: map[string]any{
			"vault": ev.Vault,
			"until": timeString(ev.Until),
			"time":  timeString(ev.Time),
		}})
	case engine.EventView:
		if st := b.boxFor(ev.Vault, ev.Plugin); st != nil {
			go b.checkLoginBox(st)
		}
		b.send(Event{Event: "plugin.view", Data: map[string]any{
			"vault":  ev.Vault,
			"plugin": ev.Plugin,
			"time":   timeString(ev.Time),
		}})
	case engine.EventRules:
		b.send(Event{Event: "rules.changed", Data: map[string]any{"vault": ev.Vault}})
	case engine.EventApprovalPending:
		b.send(Event{Event: "approval.pending", Data: map[string]any{
			"vault":  ev.Vault,
			"app":    ev.App,
			"reason": ev.Reason,
		}})
	case engine.EventSecurityKeyStep:
		b.send(Event{Event: "securitykey.step", Data: map[string]any{
			"step":  ev.Reason,
			"state": ev.State,
			"error": ev.Error,
		}})
	case engine.EventUnlockStep:
		b.send(Event{Event: "unlock.step", Data: map[string]any{
			"step":  ev.Reason,
			"state": ev.State,
			"error": ev.Error,
		}})
	case engine.EventApprovalDone:
		b.send(Event{Event: "approval.done", Data: map[string]any{
			"vault": ev.Vault,
		}})
	}
}

func (b *Bridge) pushActivity() {
	list, err := b.core.ListVaults()
	if err != nil {
		return
	}
	now := timeString(b.clock.Now())
	for _, v := range list {
		if v.State != "open" {
			continue
		}
		b.send(Event{Event: "activity.tick", Data: map[string]any{
			"vault": v.Name,
			"time":  now,
		}})
	}
}

func newPlanID() (string, error) {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf[:]), nil
}

func (b *Bridge) storePlan(plan installer.InstallPlan) (string, error) {
	id, err := newPlanID()
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.plans) >= MaxPlans {
		// Drop an arbitrary unused plan so a stuck UI cannot grow without bound.
		for k := range b.plans {
			delete(b.plans, k)
			break
		}
	}
	b.plans[id] = plan
	return id, nil
}

// shownUpdate is an update the page was told about and has not applied:
// the release that was read and what it adds.
type shownUpdate struct {
	plan installer.InstallPlan
	diff installer.UpdateDiff
	// res is the answer that showed what is new.
	res updateResult
}

func (b *Bridge) storeUpdate(up shownUpdate) (string, error) {
	id, err := newPlanID()
	if err != nil {
		return "", err
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.shown == nil {
		b.shown = map[string]shownUpdate{}
	}
	// One shown update for each plugin of a vault: a newer answer replaces
	// the older one, whose planId stops working.
	for k, old := range b.shown {
		if old.plan.Vault == up.plan.Vault && old.plan.ID == up.plan.ID {
			delete(b.shown, k)
		}
	}
	if len(b.shown) >= MaxPlans {
		for k := range b.shown {
			delete(b.shown, k)
			break
		}
	}
	b.shown[id] = up
	return id, nil
}

func (b *Bridge) takeUpdate(id string) (shownUpdate, error) {
	if id == "" || len(id) > 64 {
		return shownUpdate{}, errf("unknown plan")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	up, ok := b.shown[id]
	if !ok {
		return shownUpdate{}, errf("unknown plan")
	}
	delete(b.shown, id)
	return up, nil
}

func (b *Bridge) takePlan(id string) (installer.InstallPlan, error) {
	if id == "" || len(id) > 64 {
		return installer.InstallPlan{}, errf("unknown plan")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	plan, ok := b.plans[id]
	if !ok {
		return installer.InstallPlan{}, errf("unknown plan")
	}
	delete(b.plans, id)
	return plan, nil
}
