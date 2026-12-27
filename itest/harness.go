//go:build fakes

package itest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	vmfake "github.com/dlebee/credential-vault/core/fakes/vm"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Harness is one engine on fakes, rooted in a temporary directory.
type Harness struct {
	T *testing.T

	// Root is the engine data directory.
	Root string
	// Engine is the real engine under test.
	Engine *engine.Engine
	// Bio is the scripted Touch ID fake.
	Bio *biofake.Approver
	// Prompt is the scripted native prompt.
	Prompt *promptfake.Prompter
	// Sealer is the software Secure Enclave.
	Sealer *sealfake.Enclave
	// Hyper is the fake VM that runs the real guest in-process.
	Hyper *vmfake.Hypervisor
	// Inet is the fake internet.
	Inet *inetfake.Internet
	// Clock is the injected vault clock.
	Clock *Clock

	caFile    string
	muxCA     *muxCA
	gitFront  *tlsFront
	aksFront  *tlsFront
	farm      *gitFarm
	rejectGit bool

	mu          sync.Mutex
	supervisors map[string]*supervisor.Supervisor
	guestDirs   map[string]string

	// releaseDaemons makes daemonFile push the daemon the installer
	// stored instead of the host-built one. See UseReleaseDaemons.
	releaseDaemons atomic.Bool
	daemonPicks    []DaemonPick
}

// DaemonPick records which file daemonFile pushed for one daemon start.
type DaemonPick struct {
	Plugin, Daemon string
	// Installed is the daemon the installer stored from the release.
	Installed string
	// Pushed is the file the engine pushed into the vault.
	Pushed string
}

// UseReleaseDaemons makes later daemon starts push the release's own
// daemon bytes (the linux asset the installer stored) instead of the
// host-built daemon. Only a Linux host of the same arch can run them.
func (h *Harness) UseReleaseDaemons(on bool) { h.releaseDaemons.Store(on) }

// DaemonPicks returns every daemonFile decision so far, oldest first.
func (h *Harness) DaemonPicks() []DaemonPick {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]DaemonPick(nil), h.daemonPicks...)
}

type sealBridge struct{ a biometric.Approver }

func (b sealBridge) Approve(ctx context.Context, req sealer.Request) (sealer.Result, error) {
	res, err := b.a.Approve(ctx, biometric.Request{Vault: req.Vault, Reason: req.Reason})
	if err != nil {
		return sealer.Result{}, err
	}
	switch res {
	case biometric.Approved:
		return sealer.Result{Decision: sealer.Approved}, nil
	case biometric.TimedOut:
		return sealer.Result{Decision: sealer.TimedOut}, nil
	default:
		return sealer.Result{Decision: sealer.Cancelled}, nil
	}
}

type pubDNS struct{}

func (pubDNS) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return []net.IPAddr{{IP: net.ParseIP("1.2.3.4")}}, nil
}

type nopUnlock struct{}

func (nopUnlock) Unlock(context.Context, []byte) error { return nil }

// NewHarness starts a fresh engine on fakes.
func NewHarness(t *testing.T) *Harness {
	t.Helper()
	requireBuild(t)
	root := engineRoot(t)
	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(sealBridge{a: bio})
	hyper := vmfake.New()
	mux, err := newMuxCA()
	if err != nil {
		t.Fatal(err)
	}
	// The harness serves the AKS host itself, under the mux's authority,
	// and a cluster trusts only the authority its kubeconfig names.
	inet, err := inetfake.Start(inetfake.Config{AKSCA: mux.pem})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = inet.Close() })
	caFile := filepath.Join(root, "fake-ca.pem")
	pem := append(append([]byte{}, inet.CACertPEM()...), mux.pem...)
	if err := os.WriteFile(caFile, pem, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", caFile)
	t.Setenv("CV_DOCTL_CANNED", "")
	t.Setenv("CV_LINODE_STANDIN_NET", "1")

	clock := NewClock(time.Date(2026, 12, 18, 15, 0, 0, 0, time.UTC))
	h := &Harness{
		T: t, Root: root, Bio: bio, Prompt: pr, Sealer: enc, Hyper: hyper,
		Inet: inet, Clock: clock, caFile: caFile, muxCA: mux,
	}

	farmRoot := filepath.Join(root, "gitfarm")
	if _, err := execLookGit(); err == nil {
		if err := os.MkdirAll(farmRoot, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := prepareGitFarm(farmRoot); err != nil {
			t.Logf("git farm: %v", err)
		} else {
			h.farm = &gitFarm{root: farmRoot, token: inetfake.DefaultGitHubToken, reject: &h.rejectGit}
		}
	}
	gitH, err := startTLSFront(mux, "github.com", githubMuxHandler(inet, h.farm))
	if err != nil {
		t.Fatal(err)
	}
	h.gitFront = gitH
	t.Cleanup(gitH.Close)

	aksCA := filepath.Join(root, "aks-ca.pem")
	if err := os.WriteFile(aksCA, mux.pem, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CV_ITEST_AKS_CA", aksCA)
	aksH, err := startTLSFront(mux, inetfake.AKSHost, &aksFarm{token: inetfake.DefaultAKSToken, inet: inet})
	if err != nil {
		t.Fatal(err)
	}
	h.aksFront = aksH
	t.Cleanup(aksH.Close)

	if err := hyper.SetGuest(h.guest); err != nil {
		t.Fatal(err)
	}
	eng, err := engine.New(engine.Config{
		Root:        root,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: h.dial,
		Resolver:    pubDNS{},
		Clock:       clock,
		Arch:        runtime.GOARCH,
		Sources: &toolsrc.Resolver{
			GitHubAPI: toolGitHub,
			KubeBase:  kubeBase,
			PyPIBase:  pypiBase,
		},
		DaemonFile: h.daemonFile,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	h.Engine = eng
	return h
}

func engineRoot(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	probe := filepath.Join(dir, "sockets", "prod", "kubernetes", "kubectl.sock")
	if len(probe) < 100 {
		return dir
	}
	short, err := os.MkdirTemp("/tmp", "cvi")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(short) })
	return short
}

func (h *Harness) daemonFile(plugin, daemon, installed string) (string, error) {
	pushed := installed
	if p, ok := daemonBin[plugin+"/"+daemon]; ok && !h.releaseDaemons.Load() {
		pushed = p
	}
	h.mu.Lock()
	h.daemonPicks = append(h.daemonPicks, DaemonPick{Plugin: plugin, Daemon: daemon, Installed: installed, Pushed: pushed})
	h.mu.Unlock()
	return pushed, nil
}

func (h *Harness) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, ok := egress.DialHost(ctx)
	if !ok {
		return nil, fmt.Errorf("missing dial host for %s", address)
	}
	switch host {
	case "github.com":
		if h.gitFront != nil {
			return (&net.Dialer{}).DialContext(ctx, "tcp", h.gitFront.addr)
		}
	case inetfake.AKSHost:
		if h.aksFront != nil {
			return (&net.Dialer{}).DialContext(ctx, "tcp", h.aksFront.addr)
		}
	}
	return h.Inet.DialContext(ctx, network, net.JoinHostPort(host, "443"))
}

func (h *Harness) guest(g vmfake.GuestEnv) {
	dir, err := os.MkdirTemp("/tmp", "cvg")
	if err != nil {
		return
	}
	defer os.RemoveAll(dir)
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
	h.mu.Lock()
	if h.supervisors == nil {
		h.supervisors = map[string]*supervisor.Supervisor{}
	}
	if h.guestDirs == nil {
		h.guestDirs = map[string]string{}
	}
	h.supervisors[g.Vault()] = sup
	h.guestDirs[g.Vault()] = dir
	h.mu.Unlock()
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

// Approve scripts n Touch ID approvals.
func (h *Harness) Approve(n int) {
	h.T.Helper()
	seq := make([]biometric.Result, n)
	for i := range seq {
		seq[i] = biometric.Approved
	}
	if err := h.Bio.Script(seq...); err != nil {
		h.T.Fatal(err)
	}
}

// Setup saves the recovery code. No vault is created.
func (h *Harness) Setup() {
	h.T.Helper()
	h.Approve(1)
	if err := h.Engine.Setup(context.Background()); err != nil {
		h.T.Fatal(err)
	}
}

// CreateVault creates a locked vault named name. Setup runs first when
// the shared sign-in does not exist yet.
func (h *Harness) CreateVault(name string) {
	h.T.Helper()
	if done, err := h.Engine.SetupDone(); err != nil {
		h.T.Fatal(err)
	} else if !done {
		h.Setup()
	}
	h.Approve(1)
	if _, err := h.Engine.CreateVault(context.Background(), name, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		h.T.Fatal(err)
	}
}

// Unlock unlocks vault with reason after scripting one approval.
func (h *Harness) Unlock(vault, reason string) {
	h.T.Helper()
	h.Approve(1)
	if err := h.Engine.Unlock(context.Background(), vault, reason, 0); err != nil {
		h.T.Fatal(err)
	}
}

// CreateAndUnlock creates prod and unlocks it.
func (h *Harness) CreateAndUnlock() {
	h.T.Helper()
	h.CreateVault("prod")
	h.Unlock("prod", "unlock prod")
}

// Dist returns the built release folder for plugin id.
func (h *Harness) Dist(id string) string {
	h.T.Helper()
	d, ok := pluginDist[id]
	if !ok {
		h.T.Fatalf("plugin %s was not built", id)
	}
	return d
}

// PluginSource is the development local-folder source for id.
func PluginSource(id, dir string) installer.Source {
	return installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + id},
		Folder: &releases.LocalFolder{Dir: dir},
	}
}

// InstallPlugin plans and installs plugin id from dir into vault.
func (h *Harness) InstallPlugin(vault, id, dir string, vars map[string][]string) {
	h.T.Helper()
	plan, err := h.Engine.Plan(context.Background(), PluginSource(id, dir), vault, vars)
	if err != nil {
		h.T.Fatalf("plan %s: %v", id, err)
	}
	h.Approve(1)
	if err := h.Engine.Install(context.Background(), plan, installer.Choices{}, "Add "+id+" to vault "+vault+"."); err != nil {
		h.T.Fatalf("install %s: %v", id, err)
	}
}

// View returns the plugin view JSON.
func (h *Harness) View(vault, plugin string) json.RawMessage {
	h.T.Helper()
	view, err := h.Engine.PluginView(context.Background(), vault, plugin)
	if err != nil {
		h.T.Fatal(err)
	}
	return view
}

// Event drives one plugin ui event and returns the view.
func (h *Harness) Event(vault, plugin string, ev protocol.UIParams) json.RawMessage {
	h.T.Helper()
	view, err := h.Engine.PluginEvent(context.Background(), vault, plugin, ev)
	if err != nil {
		h.T.Fatal(err)
	}
	return view
}

// Click clicks a plugin button.
func (h *Harness) Click(vault, plugin, id string) json.RawMessage {
	h.T.Helper()
	return h.Event(vault, plugin, protocol.UIParams{Kind: protocol.UIClick, ID: id})
}

// Audit returns the vault audit log.
func (h *Harness) Audit(vault string) []audit.Entry {
	h.T.Helper()
	entries, err := h.Engine.Audit(vault, audit.Filter{})
	if err != nil {
		h.T.Fatal(err)
	}
	return entries
}

// Rules returns the vault network rules.
func (h *Harness) Rules(vault string) []rules.Rule {
	h.T.Helper()
	list, err := h.Engine.Rules(vault)
	if err != nil {
		h.T.Fatal(err)
	}
	return list
}

// ProxyURL is the loopback HTTPS_PROXY given to one guest daemon.
func (h *Harness) ProxyURL(vault, plugin, daemon string) string {
	h.T.Helper()
	h.mu.Lock()
	sup := h.supervisors[vault]
	h.mu.Unlock()
	if sup == nil {
		h.T.Fatalf("no guest supervisor for vault %s", vault)
	}
	u, err := sup.ProxyURL(plugin, daemon)
	if err != nil {
		h.T.Fatal(err)
	}
	return u
}

// GuestDir is the in-process guest directory for vault.
func (h *Harness) GuestDir(vault string) string {
	h.T.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	dir := h.guestDirs[vault]
	if dir == "" {
		h.T.Fatalf("no guest directory for vault %s", vault)
	}
	return dir
}

// ChannelFiles returns the TLS channel address and certificate paths.
func (h *Harness) ChannelFiles(vault, plugin, channel string) (addr, ca, cert, key string) {
	h.T.Helper()
	base := filepath.Join(h.Root, "channels", vault, plugin, channel)
	port, err := os.ReadFile(filepath.Join(base, "port"))
	if err != nil {
		h.T.Fatal(err)
	}
	return "https://127.0.0.1:" + strings.TrimSpace(string(port)),
		filepath.Join(base, "ca.pem"),
		filepath.Join(base, "cert.pem"),
		filepath.Join(base, "key.pem")
}

// DialChannel returns an HTTP client for a TLS channel. withCert attaches
// the client certificate.
func (h *Harness) DialChannel(vault, plugin, channel string, withCert bool) (*http.Client, string) {
	h.T.Helper()
	addr, ca, cert, key := h.ChannelFiles(vault, plugin, channel)
	return tlsClient(h.T, ca, cert, key, withCert), addr
}

// Export reads one export file under the engine export root.
func (h *Harness) Export(parts ...string) []byte {
	h.T.Helper()
	p := filepath.Join(append([]string{h.Root, "exports"}, parts...)...)
	b, err := os.ReadFile(p)
	if err != nil {
		h.T.Fatal(err)
	}
	return b
}

// WaitUntil polls fn with 20 ms ticks until it is true or 30 s pass.
func (h *Harness) WaitUntil(fn func() bool) {
	h.T.Helper()
	waitUntil(h.T, fn)
}

func waitUntil(t *testing.T, fn func() bool) {
	t.Helper()
	safety := time.NewTimer(30 * time.Second)
	defer safety.Stop()
	tick := time.NewTicker(20 * time.Millisecond)
	defer tick.Stop()
	for {
		if fn() {
			return
		}
		select {
		case <-safety.C:
			t.Fatal("timed out")
		case <-tick.C:
		}
	}
}

func tlsClient(t *testing.T, ca, cert, key string, withCert bool) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	cfg := &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	if withCert {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Certificates = []tls.Certificate{pair}
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}, Timeout: 8 * time.Second}
}

func hasKind(entries []audit.Entry, kind string) bool {
	for _, e := range entries {
		if e.Kind == kind {
			return true
		}
	}
	return false
}

func copyDir(t *testing.T, src string) string {
	t.Helper()
	dst := t.TempDir()
	ents, err := os.ReadDir(src)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0o600)
		if e.IsDir() {
			continue
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, mode); err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

func rewriteRelease(t *testing.T, dir string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	sums := strings.Builder{}
	yamlPath := filepath.Join(dir, "cvplugin.yaml")
	yaml, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := string(yaml)
	for _, e := range ents {
		if e.IsDir() || e.Name() == "SHA256SUMS" || e.Name() == "cvplugin.yaml" {
			continue
		}
		sum := fileSHA(t, filepath.Join(dir, e.Name()))
		text = replaceAssetHash(text, e.Name(), sum)
	}
	if err := os.WriteFile(yamlPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	ents, err = os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if e.IsDir() || e.Name() == "SHA256SUMS" {
			continue
		}
		fmt.Fprintf(&sums, "%s  %s\n", fileSHA(t, filepath.Join(dir, e.Name())), e.Name())
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

func replaceAssetHash(yaml, name, sum string) string {
	lines := strings.Split(yaml, "\n")
	prefix := "  " + name + ":"
	for i, line := range lines {
		if strings.HasPrefix(line, prefix) {
			lines[i] = prefix + ` "sha256:` + sum + `"`
		}
	}
	return strings.Join(lines, "\n")
}

func scanHas(t *testing.T, secret string, blobs ...[]byte) {
	t.Helper()
	for _, b := range blobs {
		if strings.Contains(string(b), secret) {
			t.Fatalf("secret appeared in scanned output")
		}
	}
}

func walkScan(t *testing.T, root, secret string) {
	t.Helper()
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if info.Size() > 4<<20 {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		if strings.Contains(string(b), secret) {
			t.Errorf("secret appeared in %s", path)
		}
		return nil
	})
}

func repoRoot(t *testing.T) string {
	t.Helper()
	return repoRootMain()
}

func execLookGit() (string, error) {
	return lookPath("git")
}
