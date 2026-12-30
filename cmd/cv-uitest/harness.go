//go:build fakes

package main

import (
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/core/fakes/kevaso"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	fakereleases "github.com/dlebee/credential-vault/core/fakes/releases"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/mcp"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
)

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

// harness is one fresh engine on fakes, wrapped in the UI bridge.
type harness struct {
	Root      string
	UIDir     string
	Seed      string
	Plugins   *pluginSet
	Engine    *engine.Engine
	Bridge    *bridge.Bridge
	Settings  *bridge.FileSettings
	Bio       *gateBio
	Prompt    *gatePrompt
	Sealer    *sealfake.Enclave
	Hyper     *vmfake.Hypervisor
	Inet      *inetfake.Internet
	Kevaso    *kevaso.Server  // the cluster at kevasoAddr
	KevasoSSH *kevaso.Machine // its control plane, at kevasoSSH
	Clock     *fakeClock
	Tools     *toolServers
	Releases  *fakereleases.Server
	innerBio  *biofake.Approver
	// Touch is the fake Touch ID availability (POST /__test/nobiometry).
	Touch    *biofake.Checker
	keepRoot bool
}

type harnessOpts struct {
	UIDir     string
	Seed      string
	Plugins   string
	Root      string
	From      string
	KeepRoot  bool
	RequireUI bool
}

func startHarness(uiDir, seed, pluginsFlag string) (*harness, error) {
	return openHarness(harnessOpts{
		UIDir:     uiDir,
		Seed:      seed,
		Plugins:   pluginsFlag,
		RequireUI: true,
	})
}

func startHarnessFrom(uiDir, seed, pluginsFlag, from string) (*harness, error) {
	return openHarness(harnessOpts{
		UIDir:     uiDir,
		Seed:      seed,
		Plugins:   pluginsFlag,
		From:      from,
		RequireUI: true,
	})
}

func openHarness(opt harnessOpts) (*harness, error) {
	absUI := ""
	if opt.RequireUI {
		if opt.UIDir == "" {
			return nil, fmt.Errorf("cv-uitest: UI dir is empty")
		}
		var err error
		absUI, err = filepath.Abs(opt.UIDir)
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: UI dir: %w", err)
		}
		st, err := os.Stat(absUI)
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: UI dir: %w", err)
		}
		if !st.IsDir() {
			return nil, fmt.Errorf("cv-uitest: UI dir is not a directory")
		}
	}

	seed := opt.Seed
	var meta snapshotMeta
	if opt.From != "" {
		from, err := filepath.Abs(opt.From)
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: snapshot: %w", err)
		}
		meta, err = readSnapshot(from)
		if err != nil {
			return nil, err
		}
		if seed == "" {
			seed = meta.Seed
		}
		if seed != meta.Seed {
			return nil, fmt.Errorf("cv-uitest: seed %q does not match snapshot %q", seed, meta.Seed)
		}
		opt.From = from
	}
	if !validSeed(seed) {
		return nil, fmt.Errorf("cv-uitest: unknown seed %q", seed)
	}

	root := opt.Root
	h := &harness{UIDir: absUI, Seed: seed, keepRoot: opt.KeepRoot}
	ok := false
	warmed := opt.From == ""
	warmDone := make(chan error, 1)
	if opt.From != "" {
		// Compile snapshot plugins while plugin-cache setup, the private
		// copy, and harness setup run. Restore then starts plugins from a
		// warm cache.
		go func() { warmDone <- warmPluginCache(opt.From) }()
	}
	defer func() {
		if !warmed {
			<-warmDone
			warmed = true
		}
		if !ok {
			_ = h.Close()
		}
	}()

	var plugs *pluginSet
	var err error
	if seed != "recovery" || opt.Plugins != "" {
		plugs, err = ensurePlugins(opt.Plugins)
		if err != nil {
			return nil, err
		}
	}
	h.Plugins = plugs
	if opt.From == "" && plugs != nil && (seed == "two-vaults" || seed == "all-plugins") {
		warmed = false
		go func() { warmDone <- warmPluginDists(plugs) }()
	}

	if opt.From != "" {
		root, err = os.MkdirTemp("/tmp", "cvu")
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: temp root: %w", err)
		}
		h.Root = root
		if err := copyDir(opt.From, root); err != nil {
			return nil, fmt.Errorf("cv-uitest: copy snapshot: %w", err)
		}
		if err := rewriteRootPaths(root, opt.From, root); err != nil {
			return nil, fmt.Errorf("cv-uitest: rewrite snapshot paths: %w", err)
		}
		if err := forgetChannelPorts(root); err != nil {
			return nil, fmt.Errorf("cv-uitest: forget snapshot channel ports: %w", err)
		}
	} else if root == "" {
		root, err = os.MkdirTemp("/tmp", "cvu")
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: temp root: %w", err)
		}
		h.Root = root
	} else if err := os.MkdirAll(root, 0o700); err != nil {
		return nil, fmt.Errorf("cv-uitest: root: %w", err)
	} else {
		h.Root = root
	}
	if h.Root == "" {
		h.Root = root
	}

	innerBio := biofake.New()
	h.innerBio = innerBio
	h.Bio = newGateBio(innerBio)
	h.Touch = &biofake.Checker{}
	h.Prompt = newGatePrompt(promptfake.New())
	h.Sealer = sealfake.New(sealBridge{a: h.Bio})
	h.Hyper = vmfake.New()
	inet, err := inetfake.Start(inetfake.Config{})
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: fake internet: %w", err)
	}
	h.Inet = inet
	var kev *kevaso.Server
	if meta.Kevaso != nil {
		kev, err = kevaso.Resume(*meta.Kevaso) // the cluster its vaults are signed in to
	} else {
		kev, err = kevaso.Start(kevasoHost)
	}
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: fake kevaso: %w", err)
	}
	h.Kevaso = kev
	if h.KevasoSSH, err = kevaso.StartMachine(kev, kevasoHost); err != nil {
		return nil, fmt.Errorf("cv-uitest: fake kevaso machine: %w", err)
	}
	h.Clock = newFakeClock(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))

	caFile := filepath.Join(root, "fake-ca.pem")
	if err := os.WriteFile(caFile, inet.CACertPEM(), 0o600); err != nil {
		return nil, err
	}
	if err := addProcessCA(inet.CACertPEM()); err != nil {
		return nil, err
	}

	if plugs != nil {
		if err := ensurePluginPath(plugs); err != nil {
			return nil, err
		}
		if err := writeKubeconfig(plugs, inet); err != nil {
			return nil, err
		}
		tools, err := startToolServers()
		if err != nil {
			return nil, err
		}
		h.Tools = tools
		if opt.From != "" {
			if err := retargetToolLocks(root, tools); err != nil {
				return nil, err
			}
		}
		rel, gh, err := startPluginReleases(plugs)
		if err != nil {
			return nil, err
		}
		h.Releases = rel
		_ = gh
		eng, err := engine.New(engine.Config{
			Root:        root,
			Approver:    h.Bio,
			TouchID:     h.Touch,
			Sealer:      h.Sealer,
			MacPassword: h.Sealer,
			Hypervisor:  h.Hyper,
			Releases:    gh,
			Sources:     tools.resolver(),
			Prompt:      h.Prompt,
			DialContext: h.dial,
			Resolver:    pubDNS{},
			Clock:       h.Clock,
			Arch:        runtime.GOARCH,
			DaemonFile:  plugs.daemonFile,
		})
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: engine: %w", err)
		}
		h.Engine = eng
	} else {
		eng, err := engine.New(engine.Config{
			Root:        root,
			Approver:    h.Bio,
			TouchID:     h.Touch,
			Sealer:      h.Sealer,
			MacPassword: h.Sealer,
			Hypervisor:  h.Hyper,
			Prompt:      h.Prompt,
			DialContext: h.dial,
			Resolver:    pubDNS{},
			Clock:       h.Clock,
			Arch:        runtime.GOARCH,
		})
		if err != nil {
			return nil, fmt.Errorf("cv-uitest: engine: %w", err)
		}
		h.Engine = eng
	}

	if err := h.Hyper.SetGuest(h.guest); err != nil {
		return nil, err
	}

	set, err := bridge.OpenFileSettings(root)
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: settings: %w", err)
	}
	h.Settings = set
	set.SetKeys(h.Engine.StateKeys())
	if st, err := set.Get(); err == nil {
		max, _ := time.ParseDuration(st.General.MaxUnlock)
		lead := 2 * time.Minute
		if st.Buddy.RemindBefore == "off" {
			lead = 0
		} else if d, err := time.ParseDuration(st.Buddy.RemindBefore); err == nil {
			lead = d
		}
		_ = h.Engine.SetUnlockLimits(max, lead)
	}
	pairs, err := mcp.OpenPairings(mcp.PairingsConfig{Root: root, Approver: h.Bio, Clock: h.Clock, Keys: h.Engine.StateKeys()})
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: mcp: %w", err)
	}
	b, err := bridge.New(bridge.Config{Core: h.Engine, Settings: set, Clock: h.Clock, Pairings: pairs, Prompt: h.Prompt})
	if err != nil {
		return nil, fmt.Errorf("cv-uitest: bridge: %w", err)
	}
	h.Bridge = b

	if opt.From != "" {
		err := <-warmDone
		warmed = true
		if err != nil {
			return nil, err
		}
		if err := restoreSnapshot(h, meta); err != nil {
			return nil, err
		}
	} else {
		if !warmed {
			err := <-warmDone
			warmed = true
			if err != nil {
				return nil, err
			}
		}
		if err := h.applySeed(seed); err != nil {
			return nil, err
		}
	}
	ok = true
	return h, nil
}

func writeKubeconfig(plugs *pluginSet, inet *inetfake.Internet) error {
	body := aksKubeconfig(inetfake.AKSHost, inetfake.DefaultAKSToken, inet.CACertPEM())
	for _, dir := range []string{plugs.BinDir, filepath.Join(plugs.BinDir, "k8s")} {
		if err := os.WriteFile(filepath.Join(dir, "kubeconfig.yaml"), []byte(body), 0o600); err != nil {
			return err
		}
	}
	return nil
}

func aksKubeconfig(host, token string, ca []byte) string {
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: aks-prod
  cluster:
    certificate-authority-data: %s
    server: https://%s
contexts:
- name: aks-prod
  context:
    cluster: aks-prod
    user: aks-prod
current-context: aks-prod
users:
- name: aks-prod
  user:
    token: %s
`, base64.StdEncoding.EncodeToString(ca), host, token)
}

// kevasoAddr is where the fake Kevaso cluster is, on a home network, and
// kevasoSSH where its control plane takes SSH.
const kevasoHost, kevasoAddr, kevasoSSH = "192.168.7.20", "192.168.7.20:6443", "192.168.7.20:22"

func (h *harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	switch address {
	case kevasoAddr:
		return (&net.Dialer{}).DialContext(ctx, network, h.Kevaso.Addr())
	case kevasoSSH:
		return (&net.Dialer{}).DialContext(ctx, network, h.KevasoSSH.Addr())
	}
	host, ok := egress.DialHost(ctx)
	if !ok {
		return nil, fmt.Errorf("missing dial host for %s", address)
	}
	return h.Inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
}

func (h *harness) guest(g vmfake.GuestEnv) {
	dir := filepath.Join(h.Root, "g", g.Vault())
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	sup, err := supervisor.New(supervisor.Config{
		Vault:      g.Vault(),
		Dir:        filepath.Join(dir, "run"),
		DataDir:    filepath.Join(dir, "data"),
		KillWait:   200 * time.Millisecond,
		ListenWait: 3 * time.Second,
	})
	if err != nil {
		return
	}
	ag, err := agent.New(agent.Config{
		Vault:      g.Vault(),
		ToolsDir:   filepath.Join(dir, "tools"),
		DaemonsDir: filepath.Join(dir, "daemons"),
		Supervisor: sup,
		Unlocker:   nopUnlock{},
		DialHost:   func() (net.Conn, error) { return g.DialHost(3128) },
	})
	if err != nil {
		return
	}
	ln, err := g.ListenVsock(agent.DefaultVsockPort)
	if err != nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = ag.Serve(ctx, ln) }()
	<-g.Stopping()
	cancel()
	_ = ln.Close()
	shut, done := context.WithTimeout(context.Background(), 2*time.Second)
	_ = sup.Shutdown(shut)
	done()
}

func (h *harness) Close() error {
	var first error
	if h.Bridge != nil {
		if err := h.Bridge.Close(); err != nil && first == nil {
			first = err
		}
	}
	if h.Engine != nil {
		if err := h.Engine.Close(); err != nil && first == nil {
			first = err
		}
	}
	if h.Inet != nil {
		if err := h.Inet.Close(); err != nil && first == nil {
			first = err
		}
	}
	if h.KevasoSSH != nil {
		if err := h.KevasoSSH.Close(); err != nil && first == nil {
			first = err
		}
	}
	if h.Kevaso != nil {
		if err := h.Kevaso.Close(); err != nil && first == nil {
			first = err
		}
	}
	if h.Tools != nil {
		h.Tools.Close()
	}
	if h.Releases != nil {
		h.Releases.Close()
	}
	if h.Root != "" && !h.keepRoot {
		_ = os.RemoveAll(h.Root)
	}
	return first
}
