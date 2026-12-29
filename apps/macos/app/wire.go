//go:build darwin && cgo

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/dlebee/credential-vault/core/boximage"
	fido2port "github.com/dlebee/credential-vault/core/ports/fido2"
	passkeyport "github.com/dlebee/credential-vault/core/ports/passkey"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/loginbox"
	"github.com/dlebee/credential-vault/apps/macos/native/biometric"
	"github.com/dlebee/credential-vault/apps/macos/native/fido2"
	"github.com/dlebee/credential-vault/apps/macos/native/passkey"
	"github.com/dlebee/credential-vault/apps/macos/native/prompt"
	"github.com/dlebee/credential-vault/apps/macos/native/sealer"
	"github.com/dlebee/credential-vault/apps/macos/vz"
	"github.com/dlebee/credential-vault/core/appsock"
	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/core/onepassword"
	sealerport "github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
)

// App is the running process: engine, bridge, socket, and lock.
type App struct {
	Root     string
	Layout   BundleLayout
	Engine   *engine.Engine
	Bridge   *bridge.Bridge
	Handler  *Handler
	Sock     *appsock.Server
	Lock     *InstanceLock
	Settings *bridge.FileSettings
	Pairs    *mcp.Pairings
	// ghStop ends the ~/.config/gh link loop and waits for it to put the
	// user's folder back.
	ghStop func()
}

type sockHandler struct{ h *Handler }

var _ appsock.Handler = sockHandler{}

func (s sockHandler) MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error {
	return s.h.MCP(ctx, token, stream)
}

func (s sockHandler) SSHAgentFor(ctx context.Context, publicKey string) (string, error) {
	return s.h.SSHAgentFor(ctx, publicKey)
}

func (s sockHandler) Shell(ctx context.Context, vault string, cols, rows int) (func(io.ReadWriter) error, error) {
	return s.h.Shell(ctx, vault, cols, rows)
}

func (s sockHandler) Status(ctx context.Context) (appsock.Status, error) {
	st, err := s.h.Status(ctx)
	if err != nil {
		return appsock.Status{}, err
	}
	raw, err := json.Marshal(st)
	if err != nil {
		return appsock.Status{}, err
	}
	var out appsock.Status
	if err := json.Unmarshal(raw, &out); err != nil {
		return appsock.Status{}, err
	}
	return out, nil
}

// Start wires the real ports, the bridge, and the helper socket.
func Start(root string, lay BundleLayout) (*App, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, fmt.Errorf("root must be an absolute path")
	}
	if err := os.MkdirAll(filepath.Join(root, "run"), 0o700); err != nil {
		return nil, err
	}
	lock, err := AcquireLock(root)
	if err != nil {
		return nil, err
	}

	approver := biometric.New()
	seal := sealer.New(approver)
	// The native sealer also makes Mac password keys (a .devicePasscode
	// Secure Enclave key); they are used through seal like Touch ID keys.
	macPw, _ := seal.(sealerport.PasswordKeys)
	pr := prompt.New()
	hyper := vz.New(vz.Config{Images: lay.Images})
	if hyper == nil {
		_ = lock.Close()
		return nil, fmt.Errorf("vz: hypervisor is nil")
	}

	helper := lay.Helper
	settings, err := bridge.OpenFileSettings(root)
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	st, err := settings.Get()
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	maxUnlock, _ := time.ParseDuration(st.General.MaxUnlock)
	lead := 2 * time.Minute
	if st.Buddy.RemindBefore == "off" {
		lead = 0
	} else if d, err := time.ParseDuration(st.Buddy.RemindBefore); err == nil {
		lead = d
	}
	// Dev builds only: every vault is locked at start, so its plugins can be
	// brought up to the bundled build.
	syncDevPlugins(root, lay)
	// Release lookups may borrow an open vault's GitHub sign-in when GitHub
	// limits anonymous requests.
	vaultGh := &vaultGitHub{root: root}
	// The throwaway login box. Its image lives in <root>/loginbox
	// (apps/macos/images/loginbox, make install ROOT=<root>); without it
	// the app gets the published one on first use, in dev builds too.
	// A release build also wants the image version this app uses; a dev
	// build takes whatever is there, such as one built locally.
	image := boxImage(root, vaultGh.routes)
	boxCfg := loginbox.Config{Dir: filepath.Join(root, "loginbox"), Logf: log.Printf}
	if appVersion != "dev" {
		boxCfg.Ready = image.Installed
	}
	box := loginbox.New(boxCfg)
	// Dev builds only: installed plugin files that equal the bundled build
	// are accepted (and recorded) even though they differ from the record.
	bundled := ""
	if appVersion == "dev" && lay.Resources != "" {
		bundled = filepath.Join(lay.Resources, "dev-plugins")
	}
	eng, err := engine.New(engine.Config{
		Root:      root,
		Approver:  approver,
		TouchID:   biometric.NewChecker(),
		Sealer:    seal,
		Passkey:   passkeyPort(),
		PasskeyRP: passkeyRP,
		// Security keys through libfido2. A key's PIN is asked in the
		// native prompt's PIN window (Prompt below), with secure keyboard
		// entry.
		SecurityKeys: securityKeyPort(root),
		MacPassword:  macPw,
		Hypervisor:   hyper,
		Releases:     pluginSource(lay, vaultGh.routes),
		Sources:      &toolsrc.Resolver{},
		Prompt:       pr,
		LoginBox:     box,
		SecretBridge: onepassword.New(func() onepassword.Settings {
			st, err := settings.Get()
			if err != nil {
				return onepassword.Settings{}
			}
			return onepassword.Settings(st.Integrations.OnePassword)
		}),
		DialContext:  (&net.Dialer{}).DialContext,
		Resolver:     net.DefaultResolver,
		Helper:       helper,
		MaxUnlock:    maxUnlock,
		ReminderLead: lead,
		AppVersion:   appVersion,

		BundledPlugins: bundled,
	})
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	openVaults := func() ([]string, error) {
		vs, err := eng.ListVaults()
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
	vaultGh.setOpen(openVaults)
	// The development-folder switch is authenticated with the state key.
	settings.SetKeys(eng.StateKeys())
	eng.SetFolderCheck(settings.CheckDeveloperFolder)
	// Dev builds only: plugins just refreshed from the bundle carry their
	// new manifests' rules (Kubernetes no longer listing the cloud hosts).
	if appVersion == "dev" {
		eng.RefreshRules()
	}
	if lead == 0 {
		if err := eng.SetUnlockLimits(maxUnlock, 0); err != nil {
			_ = eng.Close()
			_ = lock.Close()
			return nil, err
		}
	}

	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: root, Approver: eng.Approver(), Keys: eng.StateKeys()})
	if err != nil {
		_ = eng.Close()
		_ = lock.Close()
		return nil, err
	}
	// The bridge reads engine events through tee, which also nudges the
	// ~/.config/gh link so it follows unlock and lock at once.
	ghNudge := make(chan struct{}, 1)
	tee := newEventTee(eng, ghNudge)
	bcfg := bridge.Config{Core: tee, Settings: settings, Pairings: pairs, Prompt: pr, LoginBox: box, BoxImage: image}
	if adder, cmd, ok := claudeCodeHooks(helper); ok {
		bcfg.ClaudeCode, bcfg.ClaudeCodeCommand = adder, cmd
	}
	bcfg.ClaudeDesktop = ClaudeDesktop{Root: root}
	bcfg.FileLimit = NewLaunchdLimits(root)
	br, err := bridge.New(bcfg)
	if err != nil {
		_ = eng.Close()
		_ = lock.Close()
		return nil, err
	}
	mcpEng := NewMCPEngine(eng, eng.Approver())
	srv := mcp.NewServer(mcpEng, pairs)

	h := &Handler{
		Root:      root,
		Version:   appVersion,
		Engine:    eng,
		MCPServer: srv,
		// Approvals ask the installation's unlock rule, not Touch ID alone.
		Approver: eng.Approver(),
	}

	if helper != "" {
		if err := mcp.WriteHelper(root, helper); err != nil {
			_ = br.Close()
			_ = eng.Close()
			_ = lock.Close()
			return nil, err
		}
	}

	sockPath := filepath.Join(root, "run", "app.sock")
	sock, err := appsock.Listen(sockPath, sockHandler{h: h})
	if err != nil {
		_ = br.Close()
		_ = eng.Close()
		_ = lock.Close()
		return nil, err
	}

	a := &App{
		Root:     root,
		Layout:   lay,
		Engine:   eng,
		Bridge:   br,
		Handler:  h,
		Sock:     sock,
		Lock:     lock,
		Settings: settings,
		Pairs:    pairs,
	}
	if gl, err := newGhLinker(root, openVaults); err == nil {
		gl.nudge = ghNudge
		gl.notify = func(text string) { br.Notify("gh.changed", map[string]string{"text": text}) }
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { gl.run(ctx); close(done) }()
		a.ghStop = func() { cancel(); <-done }
	}
	return a, nil
}

// Shutdown locks every vault, stops VMs, and closes the socket.
func (a *App) Shutdown() error {
	if a == nil {
		return nil
	}
	var first error
	if a.ghStop != nil {
		a.ghStop() // the user's ~/.config/gh comes back before vaults lock
		a.ghStop = nil
	}
	if a.Handler != nil {
		if err := a.Handler.LockAll(); err != nil && first == nil {
			first = err
		}
	}
	if a.Bridge != nil {
		if err := a.Bridge.Close(); err != nil && first == nil {
			first = err
		}
	}
	if a.Sock != nil {
		if err := a.Sock.Close(); err != nil && first == nil {
			first = err
		}
	}
	if a.Engine != nil {
		if err := a.Engine.Close(); err != nil && first == nil {
			first = err
		}
	}
	if a.Lock != nil {
		if err := a.Lock.Close(); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// passkeyPort is the iPhone passkey port, or nil while moreMethods is off.
// Only the iPhone passkey is still behind it.
// It returns the interface, so off is a true nil.
func passkeyPort() passkeyport.Passkey {
	if moreMethods != "1" {
		return nil
	}
	return passkey.New()
}

// securityKeys is the FIDO2 port the app uses: real security keys through
// libfido2. A test build (tag fakes) may replace it with a software key.
var securityKeys = func(string) *fido2.Token { return fido2.New() }

// securityKeyPort is the security key port. It is always on: security keys
// are offered in setup, Unlock methods, another method and MCP in every build.
func securityKeyPort(root string) fido2port.Token {
	return securityKeys(root)
}

// boxImage gets the login box's image on first use: it downloads
// loginbox/v<boximage.Version> (Intel: loginbox-amd64/v...) from the
// official repository (its id pinned, the release immutable, every file checked).
func boxImage(root string, signedIn func() []http.RoundTripper) bridge.BoxImage {
	f := &boximage.Fetcher{
		Dir:    filepath.Join(root, "loginbox"),
		Source: officialGitHub(signedIn),
		Repo:   releases.Repo{Owner: officialOwner, Name: officialName},
	}
	if err := f.Clean(); err != nil {
		log.Printf("throwaway browser: clean up: %v", err)
	}
	return f
}
