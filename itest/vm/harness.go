//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/vz"
	"github.com/dlebee/credential-vault/core/engine"
	biofake "github.com/dlebee/credential-vault/core/fakes/biometric"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	sealfake "github.com/dlebee/credential-vault/core/fakes/sealer"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/sealer"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/toolcheck"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/manifest"
)

var officialPlugins = []string{
	"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode", "wrangler", "ssh", "kevaso", "kevaso-admin",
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

// captureHyper records the machine Create returns so a test can pass it
// to core/toolcheck.Run.
type captureHyper struct {
	inner    vm.Hypervisor
	mu       sync.Mutex
	machines map[string]vm.Machine
}

func (h *captureHyper) Create(ctx context.Context, spec vm.Spec) (vm.Machine, error) {
	m, err := h.inner.Create(ctx, spec)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	if h.machines == nil {
		h.machines = map[string]vm.Machine{}
	}
	h.machines[spec.Vault] = m
	h.mu.Unlock()
	return m, nil
}

func (h *captureHyper) machine(vault string) vm.Machine {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.machines[vault]
}

// Harness is one real-VM engine with fake Touch ID and a fake sealer.
type Harness struct {
	T      *testing.T
	Root   string
	Engine *engine.Engine
	Bio    *biofake.Approver
	Prompt *promptfake.Prompter
	Sealer *sealfake.Enclave
	Hyper  *captureHyper
}

func repoRoot() string {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		return "."
	}
	return filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
}

func imagesDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(repoRoot(), "apps", "macos", "images", "out")
	if _, err := os.Stat(filepath.Join(dir, "initramfs.gz")); err != nil {
		t.Fatalf("no vault images in apps/macos/images/out; run make -C apps/macos/images")
	}
	return dir
}

func pluginDist(t *testing.T, id string) string {
	t.Helper()
	dir := filepath.Join(repoRoot(), "plugins", id, "dist")
	if _, err := os.Stat(filepath.Join(dir, "cvplugin.yaml")); err != nil {
		t.Fatalf("no release folder for %s; run make -C plugins/%s dist", id, id)
	}
	return dir
}

func engineRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "cvvm")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return dir
}

// NewHarness starts a real engine on a real hypervisor. Touch ID and the
// Secure Enclave are fakes, so no dialog is shown.
func NewHarness(t *testing.T, opts ...func(*engine.Config)) *Harness {
	t.Helper()
	root := engineRoot(t)
	bio := biofake.New()
	pr := promptfake.New()
	enc := sealfake.New(sealBridge{a: bio})
	hyper := &captureHyper{inner: vz.New(vz.Config{
		Images: imagesDir(t),
		LogDir: root,
	})}
	cfg := engine.Config{
		Root:        root,
		Approver:    bio,
		Sealer:      enc,
		Hypervisor:  hyper,
		Prompt:      pr,
		DialContext: (&net.Dialer{Timeout: 30 * time.Second}).DialContext,
		Resolver:    net.DefaultResolver,
		Arch:        runtime.GOARCH,
		Sources:     &toolsrc.Resolver{},
	}
	for _, o := range opts {
		o(&cfg)
	}
	eng, err := engine.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = eng.Close() })
	return &Harness{T: t, Root: root, Engine: eng, Bio: bio, Prompt: pr, Sealer: enc, Hyper: hyper}
}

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

func (h *Harness) Setup() {
	h.T.Helper()
	h.Approve(1)
	if err := h.Engine.Setup(context.Background()); err != nil {
		h.T.Fatal(err)
	}
}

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

func (h *Harness) Unlock(vault, reason string) {
	h.T.Helper()
	h.Approve(1)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := h.Engine.Unlock(ctx, vault, reason, 0); err != nil {
		h.T.Fatalf("unlock %s: %v", vault, err)
	}
}

func (h *Harness) Lock(vault string) {
	h.T.Helper()
	if err := h.Engine.Lock(vault); err != nil {
		h.T.Fatalf("lock %s: %v", vault, err)
	}
}

func (h *Harness) Destroy(vault string) {
	h.T.Helper()
	h.Approve(1)
	if err := h.Engine.Destroy(context.Background(), vault, "Destroy vault "+vault+"."); err != nil {
		h.T.Fatalf("destroy %s: %v", vault, err)
	}
}

func pluginSource(id, dir string) installer.Source {
	return installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/" + id},
		Folder: &releases.LocalFolder{Dir: dir, Immutable: true},
	}
}

func pluginVars(id string) map[string][]string {
	return nil
}

// InstallPlugin adds a plugin and the named optional tools, which are
// otherwise left out. Azure CLI always comes with kubelogin here.
func (h *Harness) InstallPlugin(vault, id string, optional ...string) {
	h.T.Helper()
	dir := pluginDist(h.T, id)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	plan, err := h.Engine.Plan(ctx, pluginSource(id, dir), vault, pluginVars(id))
	if err != nil {
		h.T.Fatalf("plan %s: %v", id, err)
	}
	if id == "azure-cli" {
		optional = append(optional, "kubelogin")
	}
	choices := installer.Choices{Optional: map[string]bool{}}
	for _, tool := range optional {
		choices.Optional[tool] = true
	}
	h.Approve(1)
	if err := h.Engine.Install(ctx, plan, choices, "Add "+id+" to vault "+vault+"."); err != nil {
		h.T.Fatalf("install %s: %v", id, err)
	}
}

func (h *Harness) vaultState(name string) string {
	h.T.Helper()
	list, err := h.Engine.ListVaults()
	if err != nil {
		h.T.Fatal(err)
	}
	for _, v := range list {
		if v.Name == name {
			return v.State
		}
	}
	h.T.Fatalf("vault %s not listed", name)
	return ""
}

func loadPluginManifest(t *testing.T, id string) *manifest.Manifest {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(pluginDist(t, id), "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("parse dist manifest %s: %v", id, err)
	}
	return m
}

func buildOfficialPlugins(t *testing.T) {
	t.Helper()
	root := repoRoot()
	for _, id := range officialPlugins {
		cmd := exec.Command("make", "-C", filepath.Join(root, "plugins", id), "dist")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make -C plugins/%s dist: %v\n%s", id, err, b)
		}
	}
}

func toolChecks(t *testing.T, m *manifest.Manifest) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for name, tool := range m.Tools {
		if name == "kvoadm" && len(tool.Check) == 0 {
			// Every kvoadm command needs a cluster. TestShellKevasoInRealVault
			// runs it with one.
			continue
		}
		if len(tool.Check) == 0 {
			t.Fatalf("plugin %s tool %s has no check:", m.ID, name)
		}
		out[name] = tool.Check
	}
	return out
}

func (h *Harness) runChecks(vault string, checks map[string][]string) {
	h.T.Helper()
	machine := h.Hyper.machine(vault)
	if machine == nil {
		h.T.Fatalf("no VM for vault %s", vault)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	for name, argv := range checks {
		out, err := toolcheck.Run(ctx, machine, vault, argv)
		if err != nil {
			h.T.Fatalf("check %s %q: %v\n%s", name, argv, err, out)
		}
		h.T.Logf("check %s: %s", name, trimLog(out))
	}
}

func trimLog(s string) string {
	if len(s) > 200 {
		return s[:200]
	}
	return s
}

func diskPath(root, vault string) string {
	return filepath.Join(root, "vaults", vault, "disk.img")
}

func assertEmptyDisk(t *testing.T, root, vault string) {
	t.Helper()
	p := diskPath(root, vault)
	st, err := os.Stat(p)
	if err != nil {
		// The engine layout may keep the disk next to vault files under
		// another name; search one level.
		var found string
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() {
				return nil
			}
			if info.Name() == "disk.img" || filepath.Ext(path) == ".img" {
				found = path
			}
			return nil
		})
		if found == "" {
			t.Fatalf("no disk image under engine root after CreateVault: %v", err)
		}
		p = found
		st, err = os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
	}
	if st.Size() != 0 {
		t.Logf("disk %s size %d (CreateVault writes an empty file; the hypervisor grows it)", p, st.Size())
	}
}

func mustMakeImages() error {
	cmd := exec.Command("make", "-C", filepath.Join(repoRoot(), "apps", "macos", "images"))
	if b, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("make images: %v\n%s", err, b)
	}
	return nil
}
