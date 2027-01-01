//go:build windows

// Package host is the part of the app that runs in the Windows service: the
// engine, the vault VMs, the bridge the window talks to, MCP and the sockets.
//
// The service has an account of its own, so other programs of the person
// cannot read its memory or its files. One process (Broker) takes the calls;
// each person at the PC then gets a process of their own (Serve), which starts
// one more for every open vault (whp.Apart).
package host

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/keys"
	"github.com/dlebee/credential-vault/apps/windows/link"
	"github.com/dlebee/credential-vault/apps/windows/loginbox"
	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/boximage"
	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/winsec"
)

const quick = 5 * time.Second

// Config is one person's side of the service.
type Config struct {
	// Root is this person's data folder.
	Root string `json:"root"`
	// SID is the person.
	SID string `json:"sid"`
	// Pipe is the name to listen on.
	Pipe string `json:"pipe"`
	// App is the window's program file. Another program is refused.
	App string `json:"app"`
	// Images holds the VM's kernel and first disk.
	Images string `json:"images"`
	// Plugins holds the plugins built with a development version.
	Plugins string `json:"plugins,omitempty"`
	// Helper is cv.exe.
	Helper  string `json:"helper,omitempty"`
	Version string `json:"version"`
	// VM is the command that runs one VM; empty is this program.
	VM []string `json:"vm,omitempty"`
	// Browser is the command that runs the throwaway browser's VM; empty is
	// this program.
	Browser []string `json:"browser,omitempty"`
	// Linger is how long vaults stay open after the window went away without
	// saying goodbye.
	Linger time.Duration `json:"linger"`
	// Home replaces the person's home folder, for tests.
	Home string `json:"home,omitempty"`
}

// core is the engine as the bridge sees it.
type core struct {
	*engine.Engine
	out chan engine.Event
}

// OpenShell asks for an approval first. On a Mac the page is enough: no other
// program can click in it. On Windows one can.
func (c *core) OpenShell(ctx context.Context, vault string, cols, rows int, sink engine.ShellSink) (*engine.Shell, error) {
	if err := c.Engine.Approve(ctx, vault, "open a terminal in "+vault); err != nil {
		return nil, err
	}
	return c.Engine.OpenShell(ctx, vault, cols, rows, sink)
}

func (c *core) Events() <-chan engine.Event { return c.out }

func newCore(eng *engine.Engine, nudge chan<- struct{}) *core {
	c := &core{Engine: eng, out: make(chan engine.Event, 256)}
	go func() {
		defer close(c.out)
		for ev := range eng.Events() {
			select {
			case nudge <- struct{}{}:
			default:
			}
			select {
			case c.out <- ev:
			default: // as the engine does: drop the newest when full
			}
		}
	}()
	return c
}

// app is one person's running engine.
type app struct {
	cfg      Config
	desk     *desk
	eng      *engine.Engine
	br       *bridge.Bridge
	settings *bridge.FileSettings
	sock     *appsock.Server
	lock     *os.File
	ghStop   func()
	box      *loginbox.Box
	pipes    agentPipes

	mu      sync.Mutex
	receive func([]byte)
	caller  *link.Caller
	stop    sync.Once
}

// Send and SetReceive are the bridge's transport: the page is in the window.
func (a *app) Send(m []byte) error {
	if p := a.desk.current(); p != nil {
		return p.Send(m)
	}
	return nil
}

func (a *app) SetReceive(f func([]byte)) {
	a.mu.Lock()
	a.receive = f
	a.mu.Unlock()
}

func (a *app) fromPage(m []byte) {
	a.mu.Lock()
	f := a.receive
	a.mu.Unlock()
	if f != nil {
		f(m)
	}
}

func (a *app) home() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.caller == nil {
		return "", errNoWindow
	}
	if a.cfg.Home != "" {
		return a.cfg.Home, nil
	}
	return a.caller.Home, nil
}

func (a *app) asPerson(f func() error) error {
	a.mu.Lock()
	c := a.caller
	a.mu.Unlock()
	if c == nil {
		return errNoWindow
	}
	return c.Do(f)
}

// folders makes the person's data folder and opens the parts of it their own
// programs use: git and kubectl read exports, cv and MCP clients connect to
// sockets.
func folders(root string) error {
	if err := winsec.MakePrivateDir(root); err != nil {
		return err
	}
	for dir, rights := range map[string]string{
		"channels": winsec.Read, "exports": winsec.Read, "mcp": winsec.Read, "gh-link": winsec.Read, "git-hookup": winsec.Read,
		"run": winsec.Connect, "sockets": winsec.Connect,
	} {
		if err := winsec.ShareDir(filepath.Join(root, dir), rights); err != nil {
			return err
		}
	}
	return nil
}

func start(cfg Config) (_ *app, err error) {
	if !filepath.IsAbs(cfg.Root) {
		return nil, errors.New("host: the data folder must be an absolute path")
	}
	if err := folders(cfg.Root); err != nil {
		return nil, err
	}
	a := &app{cfg: cfg, desk: &desk{}}
	defer func() {
		if err != nil {
			a.shutdown()
		}
	}()
	if a.lock, err = lockFile(filepath.Join(cfg.Root, "app.lock")); err != nil {
		return nil, err
	}
	if a.settings, err = bridge.OpenFileSettings(cfg.Root); err != nil {
		return nil, err
	}
	st, err := a.settings.Get()
	if err != nil {
		return nil, err
	}
	maxUnlock, _ := time.ParseDuration(st.General.MaxUnlock)
	lead := 2 * time.Minute
	if st.Buddy.RemindBefore == "off" {
		lead = 0
	} else if d, err := time.ParseDuration(st.Buddy.RemindBefore); err == nil {
		lead = d
	}
	dev := cfg.Version == "dev"
	syncDevPlugins(cfg.Root, cfg.Version, cfg.Plugins)
	hyper, err := whp.NewApart(whp.Config{Images: cfg.Images, LogDir: filepath.Join(cfg.Root, "logs")}, cfg.VM...)
	if err != nil {
		return nil, err
	}
	keyDir := filepath.Join(cfg.Root, "keys")
	hello := keys.NewHello(a.desk, keyDir)
	gh := &vaultGitHub{root: cfg.Root}
	// The throwaway browser: one built on this PC when there is one, or else
	// the published one, in development versions too.
	image := &boximage.Fetcher{Dir: filepath.Join(cfg.Root, "loginbox"), Source: officialGitHub(gh.routes),
		Repo: releases.Repo{Owner: officialOwner, Name: officialName}}
	if err := image.Clean(); err != nil {
		log.Printf("throwaway browser: %v", err)
	}
	dirs := []string{image.Dir}
	if dev {
		dirs = []string{filepath.Join(cfg.Images, "loginbox"), image.Dir}
	}
	a.box = loginbox.New(loginbox.Config{Dirs: dirs, Window: a.desk.browser, VM: cfg.Browser, Log: filepath.Join(cfg.Root, "logs", "browser.log")})
	bundled := ""
	if dev {
		bundled = cfg.Plugins
	}
	a.eng, err = engine.New(engine.Config{
		Root:           cfg.Root,
		Approver:       hello,
		TouchID:        hello,
		Sealer:         hello,
		SecurityKeys:   keys.NewToken(a.desk, keyDir),
		Hypervisor:     hyper,
		Releases:       pluginSource(cfg.Version, cfg.Plugins, gh.routes),
		Sources:        &toolsrc.Resolver{},
		Prompt:         a.desk,
		LoginBox:       a.box,
		DialContext:    (&net.Dialer{}).DialContext,
		Resolver:       net.DefaultResolver,
		Helper:         cfg.Helper,
		Home:           a.home,
		AsUser:         a.asPerson,
		AzPath:         a.desk.azPath,
		WranglerEnv:    a.desk.wranglerEnv,
		AgentPipe:      a.agentPipe,
		SystemSSH:      systemSSH(),
		MaxUnlock:      maxUnlock,
		ReminderLead:   lead,
		AppVersion:     cfg.Version,
		BundledPlugins: bundled,
	})
	if err != nil {
		return nil, err
	}
	gh.setOpen(a.openVaults)
	a.settings.SetKeys(a.eng.StateKeys())
	a.eng.SetFolderCheck(a.settings.CheckDeveloperFolder)
	if dev {
		a.eng.RefreshRules()
	}
	if lead == 0 {
		if err := a.eng.SetUnlockLimits(maxUnlock, 0); err != nil {
			return nil, err
		}
	}
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: cfg.Root, Approver: a.eng.Approver(), Keys: a.eng.StateKeys()})
	if err != nil {
		return nil, err
	}
	nudge := make(chan struct{}, 1)
	a.br, err = bridge.New(bridge.Config{
		Core: newCore(a.eng, nudge), Settings: a.settings, Pairings: pairs, Prompt: a.desk,
		ClaudeCode:        claudeCode{a.desk, cfg.Helper},
		ClaudeCodeCommand: func(token string) string { return ClaudeCodeCommand(cfg.Helper, token) },
		ClaudeDesktop:     claudeDesktop{a.desk},
		LoginBox:          a.box,
		BoxImage:          image,
	})
	if err != nil {
		return nil, err
	}
	if err := a.br.Attach(a); err != nil {
		return nil, err
	}
	if cfg.Helper != "" {
		if err := mcp.WriteHelper(cfg.Root, cfg.Helper); err != nil {
			return nil, err
		}
	}
	a.sock, err = appsock.Listen(filepath.Join(cfg.Root, "run", "app.sock"), &sockets{
		a: a, mcp: mcp.NewServer(NewMCPEngine(a.eng, a.eng.Approver()), pairs),
	})
	if err != nil {
		return nil, err
	}
	a.ghStop = a.followGh(nudge)
	return a, nil
}

func lockFile(path string) (*os.File, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_ALWAYS, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		return nil, errors.New("Credential Vault is already running for this person")
	}
	if err != nil {
		return nil, fmt.Errorf("host: %s: %w", path, err)
	}
	return os.NewFile(uintptr(h), path), nil
}

func (a *app) openVaults() ([]string, error) {
	vs, err := a.eng.ListVaults()
	if err != nil {
		return nil, err
	}
	var open []string
	for _, v := range vs {
		if v.State == "open" {
			open = append(open, v.Name)
		}
	}
	return open, nil
}

func (a *app) lockAll() error {
	names, err := a.openVaults()
	for _, n := range names {
		err = errors.Join(err, a.eng.Lock(n))
	}
	return err
}

// shutdown locks every vault and closes everything. Calling it again waits.
func (a *app) shutdown() {
	a.stop.Do(func() {
		if a.ghStop != nil {
			a.ghStop() // gh gets the person's own folder back first
		}
		if a.box != nil {
			a.box.Close()
		}
		if a.eng != nil {
			if err := a.lockAll(); err != nil {
				log.Printf("lock: %v", err)
			}
		}
		if a.br != nil {
			_ = a.br.Close()
		}
		if a.sock != nil {
			_ = a.sock.Close()
		}
		if a.eng != nil {
			_ = a.eng.Close()
		}
		a.pipes.close()
		if a.lock != nil {
			_ = a.lock.Close()
		}
		a.mu.Lock()
		if a.caller != nil {
			a.caller.Close()
			a.caller = nil
		}
		a.mu.Unlock()
	})
}

func (a *app) state() (State, error) {
	done, err := a.eng.SetupDone()
	if err != nil {
		return State{}, err
	}
	vs, err := a.eng.ListVaults()
	if err != nil {
		return State{}, err
	}
	st, err := a.settings.Get()
	return State{Version: a.cfg.Version, Root: a.cfg.Root, SetupDone: done, Vaults: vs, Settings: st}, err
}

// sockets serves cv: MCP, git signing, status and shells.
type sockets struct {
	a   *app
	mcp *mcp.Server
}

func (s *sockets) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	defer stream.Close()
	return s.mcp.ServePeer(ctx, stream, stream, token, mcp.Peer{PID: appsock.PeerPID(stream)})
}

func (s *sockets) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	if _, err := parsePublicKey(publicKey); err != nil {
		return "", err
	}
	open, err := s.a.openVaults()
	if err != nil {
		return "", err
	}
	var last error
	for _, v := range open {
		sock := GitSSHSocket(s.a.cfg.Root, v)
		held, err := AgentHoldsKey(ctx, sock, publicKey)
		if held {
			return sock, nil
		}
		if err != nil {
			last = err
		}
	}
	if last != nil {
		return "", fmt.Errorf("no open vault holds that key: %w", last)
	}
	return "", errors.New("no open vault holds that key")
}

func (s *sockets) Status(context.Context) (appsock.Status, error) {
	vs, err := s.a.eng.ListVaults()
	if err != nil {
		return appsock.Status{}, err
	}
	out := appsock.Status{Version: s.a.cfg.Version}
	for _, v := range vs {
		if v.State == "" {
			v.State = "locked"
		}
		out.Vaults = append(out.Vaults, appsock.Vault{Name: v.Name, State: v.State})
	}
	return out, nil
}

func (s *sockets) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	return openShell(ctx, s.a.eng, vault, cols, rows)
}

// handle answers the window.
func (a *app) handle(quit func()) link.Handler {
	return func(ctx context.Context, op string, raw json.RawMessage) (any, error) {
		switch op {
		case opState:
			return a.state()
		case opUnlock, opLock:
			v, err := in[string](raw)
			if err != nil {
				return nil, err
			}
			if op == opLock {
				return nil, a.eng.Lock(v)
			}
			return nil, a.eng.Unlock(ctx, v, "unlock "+v, 0)
		case opLockAll:
			return nil, a.lockAll()
		case opQuit:
			err := a.lockAll()
			quit()
			return nil, err
		}
		return nil, errors.New("the service does not know this request")
	}
}

// Serve runs one person's side of the service until ctx ends or their window
// is gone. ready is called once the pipe takes calls.
func Serve(ctx context.Context, cfg Config, ready func()) error {
	sid, err := windows.StringToSid(cfg.SID)
	if err != nil {
		return fmt.Errorf("host: person: %w", err)
	}
	if me, err := winsec.CurrentUser(); err != nil {
		return err
	} else if !me.Equals(sid) {
		winsec.SetGuest(sid)
	}
	if cfg.Linger <= 0 {
		cfg.Linger = 30 * time.Second
	}
	a, err := start(cfg)
	if err != nil {
		return err
	}
	defer a.shutdown()
	ctx, quit := context.WithCancel(ctx)
	defer quit()
	ln, err := link.Listen(cfg.Pipe, cfg.SID)
	if err != nil {
		return err
	}
	defer ln.Close()
	ready()
	conns := make(chan net.Conn)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				quit()
				return
			}
			go func() {
				if greet(c) != nil {
					_ = c.Close()
					return
				}
				select {
				case conns <- c:
				case <-ctx.Done():
					_ = c.Close()
				}
			}()
		}
	}()
	idle := time.NewTimer(cfg.Linger)
	defer idle.Stop()
	gone := make(chan *link.Peer, 8)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-idle.C:
			return nil // vaults do not stay open with nothing to show it
		case p := <-gone:
			if a.desk.drop(p) {
				idle.Reset(cfg.Linger)
			}
		case c := <-conns:
			who, err := link.Who(c)
			if err == nil && (!who.SID.Equals(sid) || !link.SameFile(who.Exe, cfg.App)) {
				err = fmt.Errorf("%s is not Credential Vault's window", who.Exe)
				who.Close()
			}
			if err != nil {
				log.Printf("refused: %v", err)
				_ = c.Close()
				continue
			}
			a.mu.Lock()
			old := a.caller
			a.caller = who
			a.mu.Unlock()
			_ = old // its rights may be in use this moment; the process is short-lived
			p, err := link.NewPeer(c, true, a.handle(func() { time.AfterFunc(200*time.Millisecond, quit) }), a.fromPage)
			if err != nil {
				_ = c.Close()
				continue
			}
			idle.Stop()
			a.desk.set(p)
			go func() { <-p.Done(); gone <- p }()
		}
	}
}

// hello is the first byte of a connection: Windows names a caller only after
// something was read from it.
const hello = 1

func greet(c net.Conn) error {
	_ = c.SetReadDeadline(time.Now().Add(quick))
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil {
		return err
	}
	if b[0] != hello {
		return errors.New("not a window")
	}
	return c.SetReadDeadline(time.Time{})
}

var (
	_ appsock.Handler    = (*sockets)(nil)
	_ bridge.Core        = (*core)(nil)
	_ bridge.Transport   = (*app)(nil)
	_ biometric.Approver = (*keys.HelloKeys)(nil)
)
