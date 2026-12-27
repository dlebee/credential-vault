package supervisor

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// DefaultKillWait is how long shutdown waits after SIGTERM before SIGKILL.
const DefaultKillWait = 5 * time.Second

var (
	// ErrUnknownPlugin means the plugin was not given to Start.
	ErrUnknownPlugin = errors.New("unknown plugin")
	// ErrUnknownDaemon means the plugin is known and the daemon is not.
	ErrUnknownDaemon = errors.New("unknown daemon")
	// ErrUnknownChannel means the daemon is known and the channel is not.
	ErrUnknownChannel = errors.New("unknown channel")
	// ErrNotConnected means the supervisor is not connected to the daemon's
	// control socket: the daemon has not started listening, or the
	// connection dropped and has not been restored.
	ErrNotConnected = errors.New("daemon not connected")
)

// Daemon is one program to run.
type Daemon struct {
	// Plugin is the plugin id. It matches [a-z0-9-]{1,63}.
	Plugin string
	// Name is the daemon name, with the same grammar as Plugin.
	Name string
	// Path is the absolute path of the daemon binary.
	Path string
	// Args are the arguments, not including the binary path.
	Args []string
	// Channels are the channel names from the manifest. The daemon listens
	// on the socket path in CV_CHANNEL_<NAME>_SOCKET for each one.
	Channels []string
	// Integration is the plugin's integrations from its manifest, nil for
	// none. A plugin that accepts calls gets CV_INTEGRATION_SOCKET on each
	// daemon; a plugin that provides calls answers them on its daemon.
	Integration *Integration
}

// Config is the vault this supervisor runs and the knobs tests replace.
type Config struct {
	// Vault is the vault name put in CV_VAULT. It matches [a-z0-9-]{1,63}.
	Vault string
	// Dir is the absolute directory sockets are created under.
	Dir string
	// DataDir is the vault data root. Each daemon is given
	// CV_DATA_DIR=<DataDir>/<plugin>/<daemon>, created 0700.
	// Empty uses <Dir>/data. The directory is kept across daemon
	// restarts and supervisor restarts, and removed when the plugin
	// is stopped.
	DataDir string
	// WorkDir is the daemon's working directory. Empty uses the supervisor
	// process's current directory.
	WorkDir string
	// Home is HOME for every daemon: the vault's one home, shared with the
	// shell and every tool, so gh, az, doctl and linode-cli keep their
	// logins in their usual folders (~/.config/gh, ~/.azure, ...). Empty
	// uses <DataDir>/../home, created 0700 (tests).
	Home string
	// Path is PATH for every daemon. Empty uses the supervisor process's
	// own PATH. The vault's init sets it, so that the tools folder comes
	// first for daemons without being on init's own PATH.
	Path string
	// Root, when set, returns the directory each daemon is started in as
	// its root (chroot, Linux only): the vault's assembled tool root, where
	// the runtime layers (libc, python, certs) and the tools live. Without
	// it a daemon cannot run a tool that needs a runtime. Empty string
	// means no chroot. It is read at every start and restart.
	Root func() string
	// Proxy is ignored. Each daemon is given its own loopback HTTPS_PROXY
	// port. The field remains so older callers still compile.
	Proxy string
	// LogLines is the stdout/stderr ring size. Empty means DefaultLogLines.
	// Values above 10000 are brought down to 10000.
	LogLines int
	// BaseBackoff is the first restart delay. Empty means DefaultBackoff.
	BaseBackoff time.Duration
	// MaxBackoff caps the restart delay. Empty means MaxBackoff. A larger
	// value is brought down to MaxBackoff.
	MaxBackoff time.Duration
	// KillWait is the SIGTERM to SIGKILL gap. Empty means DefaultKillWait.
	KillWait time.Duration
	// ListenWait is how long Start waits for a daemon to listen on its
	// control socket. Empty means DefaultListenWait.
	ListenWait time.Duration
	// Now is the clock. Empty means time.Now.
	Now func() time.Time
	// Sleep waits for a restart delay. A cancelled context ends the wait.
	// Empty sleeps on the real clock. Tests pass a function that records the
	// delay and returns without waiting.
	Sleep func(ctx context.Context, d time.Duration) error
}

// DaemonStatus is one daemon's process state.
type DaemonStatus struct {
	// Plugin is the plugin id passed to Start.
	Plugin string
	// Name is the daemon name passed to Start.
	Name string
	// PID is the current process. Zero means it is not running.
	PID int
	// Running is true while that process has been started and has not exited.
	Running bool
	// Restarts counts exits that were followed by a restart delay.
	// Shutdown does not count as a restart.
	Restarts int
	// Since is when the current or most recent process was started.
	Since time.Time
	// LastExit is the previous process's wait error, or "exited 0".
	// Empty means the daemon has not exited yet.
	LastExit string
}

// Supervisor runs the daemons of one vault.
//
// The methods are safe for concurrent use. Start is called once; a second
// call returns an error. Shutdown can be called more than once.
type Supervisor struct {
	vault      string
	dir        string
	dataDir    string
	workDir    string
	home       string
	path       string
	root       func() string
	logLines   int
	base       time.Duration
	max        time.Duration
	killWait   time.Duration
	listenWait time.Duration
	nowFn      func() time.Time
	sleepFn    func(context.Context, time.Duration) error

	mu      sync.Mutex
	started bool
	ctx     context.Context
	cancel  context.CancelFunc
	procs   []*proc
	subs    map[string][]*sub
	wg      sync.WaitGroup
	sockSeq int
	relay   relay
}

// New checks cfg and creates a supervisor that has not started any daemons.
func New(cfg Config) (*Supervisor, error) {
	if !validName(cfg.Vault) {
		return nil, errors.New("supervisor: vault: invalid name")
	}
	if cfg.Dir == "" || !filepath.IsAbs(cfg.Dir) {
		return nil, errors.New("supervisor: directory must be absolute")
	}
	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: directory: %w", err)
	}
	if err := os.Chmod(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: directory: %w", err)
	}
	dataDir := cfg.DataDir
	if dataDir == "" {
		dataDir = filepath.Join(cfg.Dir, "data")
	}
	if !filepath.IsAbs(dataDir) {
		return nil, errors.New("supervisor: data directory must be absolute")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: data directory: %w", err)
	}
	home := cfg.Home
	if home == "" {
		home = filepath.Join(filepath.Dir(dataDir), "home")
	}
	if !filepath.IsAbs(home) {
		return nil, fmt.Errorf("supervisor: home %q is not absolute", home)
	}
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: home: %w", err)
	}
	if err := os.Chmod(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("supervisor: data directory: %w", err)
	}
	if cfg.WorkDir != "" {
		if !filepath.IsAbs(cfg.WorkDir) {
			return nil, errors.New("supervisor: work directory must be absolute")
		}
		info, err := os.Stat(cfg.WorkDir)
		if err != nil {
			return nil, fmt.Errorf("supervisor: work directory: %w", err)
		}
		if !info.IsDir() {
			return nil, errors.New("supervisor: work directory is not a directory")
		}
	}
	if strings.ContainsAny(cfg.Path, "\x00\r\n") {
		return nil, errors.New("supervisor: path must be one line")
	}
	if cfg.Proxy != "" && (strings.ContainsAny(cfg.Proxy, "\x00\r\n") || strings.TrimSpace(cfg.Proxy) == "") {
		return nil, errors.New("supervisor: proxy must be one line")
	}
	base := cfg.BaseBackoff
	if base == 0 {
		base = DefaultBackoff
	}
	if base < 0 {
		return nil, errors.New("supervisor: negative backoff")
	}
	maxBack := cfg.MaxBackoff
	if maxBack == 0 {
		maxBack = MaxBackoff
	}
	if maxBack < 0 {
		return nil, errors.New("supervisor: negative backoff")
	}
	if maxBack > MaxBackoff {
		maxBack = MaxBackoff
	}
	if base > maxBack {
		base = maxBack
	}
	logs := cfg.LogLines
	if logs <= 0 {
		logs = DefaultLogLines
	}
	if logs > maxLogLines {
		logs = maxLogLines
	}
	kill := cfg.KillWait
	if kill == 0 {
		kill = DefaultKillWait
	}
	if kill < 0 {
		return nil, errors.New("supervisor: negative kill wait")
	}
	listenWait := cfg.ListenWait
	if listenWait == 0 {
		listenWait = DefaultListenWait
	}
	if listenWait < 0 {
		return nil, errors.New("supervisor: negative listen wait")
	}
	return &Supervisor{
		vault:      cfg.Vault,
		dir:        cfg.Dir,
		dataDir:    dataDir,
		home:       home,
		path:       cfg.Path,
		workDir:    cfg.WorkDir,
		root:       cfg.Root,
		logLines:   logs,
		base:       base,
		max:        maxBack,
		killWait:   kill,
		listenWait: listenWait,
		nowFn:      cfg.Now,
		sleepFn:    cfg.Sleep,
		subs:       map[string][]*sub{},
	}, nil
}

// Vault returns the vault name from New.
func (s *Supervisor) Vault() string {
	if s == nil {
		return ""
	}
	return s.vault
}

// Start launches each daemon. It returns when each daemon has started
// listening on its control socket and the supervisor has connected, or
// when a daemon exits before listening (the restart loop then continues).
// A daemon that stays up without listening fails Start after ListenWait.
// Cancelling ctx stops them the same way Shutdown does. Start is called once.
func (s *Supervisor) Start(ctx context.Context, specs []Daemon) error {
	if s == nil {
		return errors.New("supervisor: nil supervisor")
	}
	if err := s.validate(specs); err != nil {
		return err
	}
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("supervisor: already started")
	}
	s.started = true
	if ctx == nil {
		ctx = context.Background()
	}
	s.ctx, s.cancel = context.WithCancel(ctx)
	s.mu.Unlock()

	for _, spec := range specs {
		if err := s.startOne(spec); err != nil {
			s.stop(context.Background())
			return err
		}
	}
	return nil
}

// Add starts more daemons after Start. A supervisor that has not started
// yet is started with specs. A daemon that is already running is refused.
func (s *Supervisor) Add(ctx context.Context, specs []Daemon) error {
	if s == nil {
		return errors.New("supervisor: nil supervisor")
	}
	if err := s.validate(specs); err != nil {
		return err
	}
	s.mu.Lock()
	started := s.started
	s.mu.Unlock()
	if !started {
		return s.Start(ctx, specs)
	}
	for _, spec := range specs {
		s.mu.Lock()
		dup := false
		for _, p := range s.procs {
			if p.plugin == spec.Plugin && p.name == spec.Name {
				dup = true
				break
			}
		}
		s.mu.Unlock()
		if dup {
			return fmt.Errorf("supervisor: %s/%s: already running", spec.Plugin, spec.Name)
		}
		if err := s.startOne(spec); err != nil {
			return err
		}
	}
	return nil
}

// StopPlugin stops every daemon of plugin and removes them from Status.
// Their data folders under the data root are kept, so state survives a
// failed start or a restart. A plugin that is not running is not an error.
func (s *Supervisor) StopPlugin(plugin string) error {
	if s == nil {
		return errors.New("supervisor: nil supervisor")
	}
	if !validName(plugin) {
		return fmt.Errorf("supervisor: plugin: invalid name %q", clip(plugin))
	}
	s.mu.Lock()
	var stopping []*proc
	kept := s.procs[:0]
	for _, p := range s.procs {
		if p.plugin == plugin {
			stopping = append(stopping, p)
			continue
		}
		kept = append(kept, p)
	}
	s.procs = kept
	s.mu.Unlock()
	s.setIntegration(plugin, nil)
	for _, p := range stopping {
		if p.cancel != nil {
			p.cancel()
		}
	}
	for _, p := range stopping {
		if p.done != nil {
			<-p.done
		}
		p.closeProxy()
	}
	return nil
}

// RemovePlugin stops every daemon of plugin like StopPlugin and then deletes
// the plugin's data folders. Use it only when the plugin is uninstalled.
func (s *Supervisor) RemovePlugin(plugin string) error {
	if err := s.StopPlugin(plugin); err != nil {
		return err
	}
	if err := os.RemoveAll(filepath.Join(s.dataDir, plugin)); err != nil {
		return fmt.Errorf("supervisor: remove data for %s: %w", plugin, err)
	}
	return nil
}

// Shutdown stops every daemon. Each running process is sent SIGTERM, then
// SIGKILL after the configured kill wait. Shutdown waits until the daemon
// goroutines have finished, or until ctx is done.
func (s *Supervisor) Shutdown(ctx context.Context) error {
	if s == nil {
		return errors.New("supervisor: nil supervisor")
	}
	return s.stop(ctx)
}

func (s *Supervisor) stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	s.mu.Lock()
	cancel := s.cancel
	s.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		s.closeProxies()
		return nil
	case <-ctx.Done():
		s.closeProxies()
		return fmt.Errorf("supervisor: shutdown: %w", ctx.Err())
	}
}

func (s *Supervisor) closeProxies() {
	s.mu.Lock()
	procs := append([]*proc(nil), s.procs...)
	s.mu.Unlock()
	for _, p := range procs {
		p.closeProxy()
	}
}

// TakeProxyListener returns the loopback listener for one daemon's
// HTTPS_PROXY port. The caller owns the listener after this call.
func (s *Supervisor) TakeProxyListener(plugin, daemon string) (net.Listener, error) {
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.proxyLn == nil {
		return nil, errors.New("supervisor: proxy listener is closed")
	}
	if p.proxyTaken {
		return nil, errors.New("supervisor: proxy listener already taken")
	}
	p.proxyTaken = true
	return p.proxyLn, nil
}

// ProxyURL is the HTTPS_PROXY value given to that daemon.
func (s *Supervisor) ProxyURL(plugin, daemon string) (string, error) {
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return "", err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.proxyURL == "" {
		return "", errors.New("supervisor: proxy is not assigned")
	}
	return p.proxyURL, nil
}

// Status returns one entry per daemon, sorted by plugin id then daemon name.
// The slice is a snapshot and is never nil.
func (s *Supervisor) Status() []DaemonStatus {
	if s == nil {
		return []DaemonStatus{}
	}
	s.mu.Lock()
	procs := append([]*proc(nil), s.procs...)
	s.mu.Unlock()
	out := make([]DaemonStatus, 0, len(procs))
	for _, p := range procs {
		out = append(out, p.status())
	}
	for i := 1; i < len(out); i++ {
		j := i
		for j > 0 && daemonLess(out[j], out[j-1]) {
			out[j], out[j-1] = out[j-1], out[j]
			j--
		}
	}
	return out
}

func daemonLess(a, b DaemonStatus) bool {
	if a.Plugin != b.Plugin {
		return a.Plugin < b.Plugin
	}
	return a.Name < b.Name
}

// Logs returns the captured stdout and stderr lines for one daemon, oldest
// first. The slice is a copy and is never nil.
func (s *Supervisor) Logs(plugin, daemon string) ([]LogLine, error) {
	p, err := s.lookup(plugin, daemon)
	if err != nil {
		return nil, err
	}
	return p.logs.snapshot(), nil
}

// HasPlugin reports whether Start was given a daemon for plugin.
func (s *Supervisor) HasPlugin(plugin string) bool {
	if s == nil || !validName(plugin) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.procs {
		if p.plugin == plugin {
			return true
		}
	}
	return false
}

func (s *Supervisor) validate(specs []Daemon) error {
	seen := map[string]struct{}{}
	for _, d := range specs {
		if !validName(d.Plugin) {
			return fmt.Errorf("supervisor: plugin: invalid name %q", clip(d.Plugin))
		}
		if !validName(d.Name) {
			return fmt.Errorf("supervisor: daemon: invalid name %q", clip(d.Name))
		}
		key := d.Plugin + "\x00" + d.Name
		if _, ok := seen[key]; ok {
			return fmt.Errorf("supervisor: duplicate daemon %s/%s", d.Plugin, d.Name)
		}
		seen[key] = struct{}{}
		if d.Path == "" || !filepath.IsAbs(d.Path) {
			return fmt.Errorf("supervisor: %s/%s: path must be absolute", d.Plugin, d.Name)
		}
		info, err := os.Stat(d.Path)
		if err != nil {
			return fmt.Errorf("supervisor: %s/%s: %w", d.Plugin, d.Name, err)
		}
		if info.IsDir() {
			return fmt.Errorf("supervisor: %s/%s: path is a directory", d.Plugin, d.Name)
		}
		cseen := map[string]struct{}{}
		for _, ch := range d.Channels {
			if !validName(ch) {
				return fmt.Errorf("supervisor: %s/%s: channel: invalid name %q", d.Plugin, d.Name, clip(ch))
			}
			if _, ok := cseen[ch]; ok {
				return fmt.Errorf("supervisor: %s/%s: duplicate channel %s", d.Plugin, d.Name, ch)
			}
			cseen[ch] = struct{}{}
		}
		for _, arg := range d.Args {
			if strings.ContainsRune(arg, 0) {
				return fmt.Errorf("supervisor: %s/%s: argument contains NUL", d.Plugin, d.Name)
			}
		}
	}
	return nil
}

func (s *Supervisor) startOne(spec Daemon) error {
	channels := make(map[string]string, len(spec.Channels))
	for _, name := range spec.Channels {
		path, err := s.allocSock(spec.Plugin, spec.Name, name)
		if err != nil {
			return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
		}
		if err := removeSock(path); err != nil {
			return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
		}
		channels[name] = path
	}
	control, err := s.allocSock(spec.Plugin, spec.Name, "c")
	if err != nil {
		return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
	}
	if err := removeSock(control); err != nil {
		return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
	}
	dataPath, err := s.daemonDataDir(spec.Plugin, spec.Name)
	if err != nil {
		return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
	}
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("supervisor: %s/%s: proxy: %w", spec.Plugin, spec.Name, err)
	}
	proxyURL := "http://" + proxyLn.Addr().String()
	env := buildEnv(s.vault, proxyURL, control, dataPath, s.home, s.path, channels)
	var intLn net.Listener
	s.setIntegration(spec.Plugin, spec.Integration)
	if spec.Integration != nil && len(spec.Integration.Accepts) > 0 {
		path, err := s.allocSock(spec.Plugin, spec.Name, "i")
		if err == nil {
			err = removeSock(path)
		}
		if err == nil {
			intLn, err = net.Listen("unix", path)
		}
		if err != nil {
			_ = proxyLn.Close()
			return fmt.Errorf("supervisor: %s/%s: integration socket: %w", spec.Plugin, spec.Name, err)
		}
		env = append(env, "CV_INTEGRATION_SOCKET="+path)
	}
	p := &proc{
		plugin:      spec.Plugin,
		name:        spec.Name,
		path:        spec.Path,
		args:        append([]string(nil), spec.Args...),
		env:         env,
		intLn:       intLn,
		proxyLn:     proxyLn,
		proxyURL:    proxyURL,
		workDir:     s.workDir,
		root:        s.root,
		controlPath: control,
		channels:    channels,
		logs:        newRing(s.logLines),
		base:        s.base,
		max:         s.max,
		killWait:    s.killWait,
		listenWait:  s.listenWait,
		now:         s.now,
		sleepFn:     s.sleep,
		done:        make(chan struct{}),
		deliver: func(msg []byte) {
			if s.relayReply(msg) {
				return
			}
			s.fanout(spec.Plugin, spec.Name, msg)
		},
	}
	s.mu.Lock()
	parent := s.ctx
	s.procs = append(s.procs, p)
	s.mu.Unlock()
	if parent == nil {
		parent = context.Background()
	}
	pctx, pcancel := context.WithCancel(parent)
	p.cancel = pcancel
	if intLn != nil {
		go s.serveIntegration(pctx, intLn, spec.Plugin, spec.Name)
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		defer close(p.done)
		p.loop(pctx)
	}()
	if err := p.waitControl(pctx, p.listenWait); err != nil {
		p.closeProxy()
		return fmt.Errorf("supervisor: %s/%s: %w", spec.Plugin, spec.Name, err)
	}
	return nil
}

func (p *proc) closeProxy() {
	if p == nil {
		return
	}
	p.mu.Lock()
	ln := p.proxyLn
	taken := p.proxyTaken
	p.proxyLn = nil
	il := p.intLn
	p.intLn = nil
	p.mu.Unlock()
	if ln != nil && !taken {
		_ = ln.Close()
	}
	if il != nil {
		_ = il.Close()
	}
}

func (s *Supervisor) now() time.Time {
	if s.nowFn != nil {
		return s.nowFn()
	}
	return time.Now()
}

func (s *Supervisor) sleep(ctx context.Context, d time.Duration) error {
	if s.sleepFn != nil {
		return s.sleepFn(ctx, d)
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (s *Supervisor) lookup(plugin, daemon string) (*proc, error) {
	if s == nil {
		return nil, fmt.Errorf("supervisor: %w", ErrUnknownPlugin)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	found := false
	for _, p := range s.procs {
		if p.plugin != plugin {
			continue
		}
		found = true
		if p.name == daemon {
			return p, nil
		}
	}
	if !found {
		return nil, fmt.Errorf("supervisor: %w", ErrUnknownPlugin)
	}
	return nil, fmt.Errorf("supervisor: %w", ErrUnknownDaemon)
}

func clip(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

func removeSock(path string) error {
	err := os.Remove(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
