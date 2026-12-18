// Package vault manages vaults on disk. A vault is a folder under ~/.cv/vaults
// holding its config, the Secure Enclave key handle, and its disk key sealed
// to that Secure Enclave key. Nothing here can open a vault without Touch ID.
//
// Milestone 1: the VM is not built yet. Unlock proves the disk key can be
// recovered with Touch ID, opens a time window, and wipes the key again.
package vault

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/src/core/keystore"
	"github.com/dlebee/credential-vault/src/core/recovery"
	"github.com/dlebee/credential-vault/src/core/seal"
)

// Config is the vault's description. It holds no secrets.
type Config struct {
	Name      string        `json:"name"`
	Created   time.Time     `json:"created"`
	Providers []string      `json:"providers"`
	Window    time.Duration `json:"window"`
	PublicKey []byte        `json:"publicKey"` // Secure Enclave public key
	// Handle is the Secure Enclave key's opaque handle. Only this Mac's
	// Secure Enclave can use it, and only after Touch ID. Kept in this file
	// so key changes are a single atomic write.
	Handle  []byte    `json:"enclaveHandle"`
	DiskKey *seal.Box `json:"diskKey"` // sealed to PublicKey
	// Recovery is the disk key sealed to the installation's recovery public
	// key (from the 12-word phrase made by cv init).
	Recovery *seal.Box `json:"recovery"`
	// Approved are extra host:port entries the owner allowed with Touch ID,
	// such as the API servers found in the vault's kubeconfig.
	Approved []string `json:"approved,omitempty"`
	// MemoryMB and CPUs size the vault VM (0 = defaults: 1024 MB, 2 CPUs).
	MemoryMB int `json:"memoryMB,omitempty"`
	CPUs     int `json:"cpus,omitempty"`
	// Git is how git on the Mac uses this vault (nil: SSH only, as vaults
	// made before HTTPS had).
	Git *Git `json:"git,omitempty"`
}

// Git is the Git plugin's setup: SSH keys (the Mac asks the vault to sign)
// and/or HTTPS (the vault adds a token to git's requests; lab e13).
type Git struct {
	SSH   bool      `json:"ssh"`
	HTTPS bool      `json:"https"`
	Hosts []GitHost `json:"hosts,omitempty"`
	// Global routes https://<host>/ remotes through this vault while it is
	// unlocked (the engine-managed active.gitconfig).
	Global bool `json:"global,omitempty"`
	// Folders route remotes in repos under these folders (includeIf).
	Folders []string `json:"folders,omitempty"`
}

// GitHost is one git host entry the vault serves over HTTPS: a preset
// (GitHub, GitLab, Bitbucket, Azure DevOps) or a custom host pattern.
type GitHost struct {
	Host   string `json:"host"`             // the entry's name: the preset's main host (github.com) or the custom pattern
	Preset string `json:"preset,omitempty"` // github, gitlab, bitbucket, azure-devops, custom; "" in vaults from before presets
	// Patterns are the hosts the vault adds this entry's token for
	// ("*.x": one label, "**.x": any depth). Empty: Host only.
	Patterns []string `json:"patterns,omitempty"`
	Push     bool     `json:"push"`  // allow pushes
	Token    string   `json:"token"` // "gh" (GitHub CLI's sign-in), "az" (Azure CLI's sign-in) or "vault" (cv-git-token in the Shell)
	// Orgs: Azure DevOps organizations whose old <org>.visualstudio.com
	// URLs git should send through the vault (git can't rewrite a wildcard).
	Orgs []string `json:"orgs,omitempty"`
	URL  string   `json:"url,omitempty"` // tests only: where the host really is
	// Upstreams: tests only, where each concrete host of a pattern really is.
	Upstreams map[string]string `json:"upstreams,omitempty"`
}

// HostPatterns is every host the entry covers.
func (h GitHost) HostPatterns() []string {
	if len(h.Patterns) > 0 {
		return h.Patterns
	}
	return []string{h.Host}
}

// GitOf is the vault's git setup, with the default for older vaults.
func (c Config) GitOf() Git {
	if c.Git == nil {
		return Git{SSH: true}
	}
	return *c.Git
}

// Status is a vault's config plus whether its window is open.
type Status struct {
	Config
	OpenUntil time.Time
}

// Open reports whether the window is open now.
func (s Status) Open() bool { return time.Now().Before(s.OpenUntil) }

// keys is the OS keystore, set by the program at start (see Use).
var keys keystore.Store

// Use sets the OS keystore. cv calls it once with platform.KeyStore().
func Use(s keystore.Store) { keys = s }

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Known providers for milestone 1.
var Providers = map[string]bool{"azure-cli": true, "kube-context": true, "git": true, "github-cli": true, "digitalocean": true, "linode": true,
	"shell": true, "shell-git": true}

// Home is ~/.cv, or $CV_HOME.
func Home() string {
	if h := os.Getenv("CV_HOME"); h != "" {
		return h
	}
	d, _ := os.UserHomeDir()
	return filepath.Join(d, ".cv")
}

// DataDisk is the vault's encrypted data disk file.
func DataDisk(name string) string { return filepath.Join(vaultDir(name), "data.img") }

func vaultDir(name string) string   { return filepath.Join(Home(), "vaults", name) }
func windowFile(name string) string { return filepath.Join(Home(), "windows", name+".json") }
func aad(name string) []byte        { return []byte("credential-vault:vault:" + name) }

func checkName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("vault name %q: use lowercase letters, digits and dashes (up to 32)", name)
	}
	return nil
}

// recoveryFile holds the installation's recovery public key. The phrase
// itself is never stored.
func recoveryFile() string { return filepath.Join(Home(), "recovery.json") }

type recoveryInfo struct {
	PublicKey []byte    `json:"publicKey"`
	Created   time.Time `json:"created"`
}

// Initialized reports whether cv init has run.
func Initialized() bool {
	_, err := os.Stat(recoveryFile())
	return err == nil
}

// Init records the recovery public key derived from phrase. It runs once.
func Init(phrase string) error {
	if Initialized() {
		return errors.New("already set up: this Mac has a recovery phrase")
	}
	priv, err := recovery.Derive(phrase)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(Home(), 0o700); err != nil {
		return err
	}
	return writeJSON(recoveryFile(), recoveryInfo{PublicKey: priv.PublicKey().Bytes(), Created: time.Now().UTC()})
}

func recoveryPublicKey() ([]byte, error) {
	b, err := os.ReadFile(recoveryFile())
	if errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("not set up yet: run cv init first")
	}
	if err != nil {
		return nil, err
	}
	var ri recoveryInfo
	if err := json.Unmarshal(b, &ri); err != nil || len(ri.PublicKey) != 65 {
		return nil, errors.New("recovery.json is damaged")
	}
	return ri.PublicKey, nil
}

// Create makes a new vault: a Touch ID-only Secure Enclave key and a random
// 32-byte disk key sealed to it, plus a second copy sealed to the recovery
// public key. No Touch ID prompt and no recovery phrase are needed.
func Create(name string, providers []string, window time.Duration) (*Config, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	if err := CheckWindow(window); err != nil {
		return nil, err
	}
	for _, p := range providers {
		if !Providers[p] {
			return nil, fmt.Errorf("unknown provider %q (supported: shell, azure-cli, kube-context, git, github-cli, digitalocean, linode)", p)
		}
	}
	recPub, err := recoveryPublicKey()
	if err != nil {
		return nil, err
	}
	dir := vaultDir(name)
	if _, err := os.Stat(dir); err == nil {
		return nil, fmt.Errorf("vault %q already exists", name)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(dir)
		}
	}()

	key, err := keys.Create()
	if err != nil {
		return nil, err
	}
	diskKey := make([]byte, 32)
	if _, err := rand.Read(diskKey); err != nil {
		return nil, err
	}
	defer seal.Wipe(diskKey)
	box, err := seal.Seal(key.PublicKey, diskKey, aad(name))
	if err != nil {
		return nil, err
	}
	rec, err := seal.Seal(recPub, diskKey, aad(name))
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Name: name, Created: time.Now().UTC(), Providers: providers, Window: window,
		PublicKey: key.PublicKey, Handle: key.Handle, DiskKey: box, Recovery: rec,
	}
	if err := writeJSON(filepath.Join(dir, "vault.json"), cfg); err != nil {
		return nil, err
	}
	ok = true
	return cfg, nil
}

func load(name string) (*Config, *keystore.Key, error) {
	if err := checkName(name); err != nil {
		return nil, nil, err
	}
	dir := vaultDir(name)
	var cfg Config
	b, err := os.ReadFile(filepath.Join(dir, "vault.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil, fmt.Errorf("no vault named %q", name)
	}
	if err != nil {
		return nil, nil, err
	}
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, nil, fmt.Errorf("vault %q: bad config", name)
	}
	if len(cfg.Handle) == 0 { // vaults made before the handle moved into vault.json
		if cfg.Handle, err = os.ReadFile(filepath.Join(dir, "enclave.handle")); err != nil {
			return nil, nil, err
		}
	}
	return &cfg, &keystore.Key{Handle: cfg.Handle, PublicKey: cfg.PublicKey}, nil
}

// Unlock asks for Touch ID, recovers the disk key, and opens the window for d
// (the vault's default when d is 0). Returns when the window closes.
func Unlock(name string, d time.Duration, requester string) (time.Time, error) {
	return UnlockAndUse(name, d, requester, nil)
}

// UnlockAndUse is Unlock, handing the disk key to use (which boots the vault)
// before the window opens. The key is wiped as soon as use returns.
func UnlockAndUse(name string, d time.Duration, requester string, use func(diskKey []byte) error) (time.Time, error) {
	return UnlockAsked(context.Background(), name, d, func(label, dur string) string {
		return fmt.Sprintf("unlock %s for %s (asked by %s)", label, dur, requester)
	}, use)
}

// UnlockAsked is UnlockAndUse with the Touch ID reason built by reason
// (from the vault's label and the window's length, e.g. "10 minutes"), and
// a prompt that is withdrawn when ctx ends (keystore.ErrCancelled).
func UnlockAsked(ctx context.Context, name string, d time.Duration, reason func(label, dur string) string, use func(diskKey []byte) error) (time.Time, error) {
	cfg, key, err := load(name)
	if err != nil {
		return time.Time{}, err
	}
	if d <= 0 {
		d = cfg.Window
	}
	shared, err := keys.AgreeContext(ctx, key, cfg.DiskKey.Ephemeral, reason(Label(name), human(d)))
	if err != nil {
		return time.Time{}, err
	}
	diskKey, err := seal.Open(cfg.DiskKey, cfg.PublicKey, shared, aad(name))
	seal.Wipe(shared)
	if err != nil {
		return time.Time{}, err
	}
	if use != nil {
		err = use(diskKey)
	}
	seal.Wipe(diskKey)
	if err != nil {
		return time.Time{}, err
	}

	until := time.Now().Add(d).UTC()
	if err := os.MkdirAll(filepath.Dir(windowFile(name)), 0o700); err != nil {
		return time.Time{}, err
	}
	return until, writeJSON(windowFile(name), map[string]time.Time{"openUntil": until})
}

// RecoverAll opens every vault with the recovery phrase, without Touch ID,
// and gives each a new Touch ID key for the current fingerprints. The phrase
// stays the same. Each vault is switched with one atomic write, so a crash
// part-way leaves every vault usable with either Touch ID or the phrase.
func RecoverAll(phrase string) ([]string, error) {
	recPub, err := recoveryPublicKey()
	if err != nil {
		return nil, err
	}
	priv, err := recovery.Derive(phrase)
	if err != nil {
		return nil, err
	}
	if string(priv.PublicKey().Bytes()) != string(recPub) {
		return nil, ErrWrongPhrase
	}
	list, err := List()
	if err != nil {
		return nil, err
	}
	var done []string
	for _, st := range list {
		cfg := st.Config
		if cfg.Recovery == nil {
			continue
		}
		eph, err := ecdh.P256().NewPublicKey(cfg.Recovery.Ephemeral)
		if err != nil {
			return done, fmt.Errorf("vault %s: %w", cfg.Name, err)
		}
		shared, err := priv.ECDH(eph)
		if err != nil {
			return done, fmt.Errorf("vault %s: %w", cfg.Name, err)
		}
		diskKey, err := seal.Open(cfg.Recovery, recPub, shared, aad(cfg.Name))
		seal.Wipe(shared)
		if err != nil {
			return done, fmt.Errorf("vault %s: %w", cfg.Name, err)
		}
		key, err := keys.Create()
		if err != nil {
			seal.Wipe(diskKey)
			return done, err
		}
		box, err := seal.Seal(key.PublicKey, diskKey, aad(cfg.Name))
		seal.Wipe(diskKey)
		if err != nil {
			return done, err
		}
		cfg.PublicKey, cfg.Handle, cfg.DiskKey = key.PublicKey, key.Handle, box
		if err := writeJSON(filepath.Join(vaultDir(cfg.Name), "vault.json"), &cfg); err != nil {
			return done, err
		}
		os.Remove(windowFile(cfg.Name))
		done = append(done, cfg.Name)
	}
	return done, nil
}

// ErrWrongPhrase means the phrase is valid words but not this Mac's phrase.
var ErrWrongPhrase = errors.New("that is a valid phrase, but not the recovery phrase for this Mac")

// Lock closes the window now. It needs no Touch ID.
func Lock(name string) error {
	if _, _, err := load(name); err != nil {
		return err
	}
	err := os.Remove(windowFile(name))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// Destroy deletes the vault and its window. No Touch ID: destroying is always
// allowed, and without the key handle the sealed disk key is unrecoverable.
func Destroy(name string) error {
	if _, _, err := load(name); err != nil {
		return err
	}
	os.Remove(windowFile(name))
	return os.RemoveAll(vaultDir(name))
}

// List returns every vault with its window state.
func List() ([]Status, error) {
	ents, err := os.ReadDir(filepath.Join(Home(), "vaults"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Status
	for _, e := range ents {
		cfg, _, err := load(e.Name())
		if err != nil {
			continue
		}
		st := Status{Config: *cfg}
		var w map[string]time.Time
		if b, err := os.ReadFile(windowFile(cfg.Name)); err == nil && json.Unmarshal(b, &w) == nil {
			st.OpenUntil = w["openUntil"]
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func writeJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func human(d time.Duration) string {
	if d == time.Minute {
		return "1 minute"
	}
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return d.String()
}

// Reset deletes every vault and the recovery key, returning this Mac to
// before setup. Like Destroy it needs no Touch ID. The audit log is kept.
func Reset() error {
	for _, p := range []string{filepath.Join(Home(), "vaults"), filepath.Join(Home(), "windows"), recoveryFile()} {
		if err := os.RemoveAll(p); err != nil {
			return err
		}
	}
	return nil
}

// Verify asks for a fresh Touch ID on the vault's own key, for actions that
// always need a new touch even while the vault is open (opening a shell).
func Verify(name, reason string) error {
	cfg, key, err := load(name)
	if err != nil {
		return err
	}
	shared, err := keys.Agree(key, cfg.DiskKey.Ephemeral, reason)
	seal.Wipe(shared)
	return err
}

// VerifyUser asks for a biometric-only Touch ID not tied to any vault, for
// approvals that belong to no vault (pairing an MCP client).
func VerifyUser(ctx context.Context, reason string) error { return keys.Verify(ctx, reason) }

// Human is how prompts say a window's length ("10 minutes").
func Human(d time.Duration) string { return human(d) }

// Label is how Touch ID prompts name a vault, so every prompt says which one.
func Label(name string) string { return "vault \u201c" + name + "\u201d" }

// Extend keeps an open vault open for one more window from now. It asks for
// a fresh Touch ID, like the unlock itself: staying open longer is the owner's call.
func Extend(name string) (time.Time, error) {
	cfg, _, err := load(name)
	if err != nil {
		return time.Time{}, err
	}
	open := false
	if list, err := List(); err == nil {
		for _, st := range list {
			if st.Name == name && st.Open() {
				open = true
			}
		}
	}
	if !open {
		return time.Time{}, errors.New("the vault is locked: unlock it instead")
	}
	d := cfg.Window
	if d <= 0 {
		d = 10 * time.Minute
	}
	if err := Verify(name, fmt.Sprintf("keep %s open for another %s", Label(name), human(d))); err != nil {
		return time.Time{}, err
	}
	until := time.Now().Add(d).UTC()
	return until, writeJSON(windowFile(name), map[string]time.Time{"openUntil": until})
}

// CheckWindow says whether d can be a vault's unlock window: whole minutes
// from 1 minute to 24 hours.
func CheckWindow(d time.Duration) error {
	if d < time.Minute || d > 24*time.Hour || d%time.Minute != 0 {
		return errors.New("the window must be whole minutes between 1 minute and 24 hours")
	}
	return nil
}

// SetWindow changes how long one unlock keeps the vault open. It asks for
// Touch ID: a longer window weakens the vault, so only the owner may change it.
func SetWindow(name string, d time.Duration) error {
	if err := CheckWindow(d); err != nil {
		return err
	}
	if err := Verify(name, fmt.Sprintf("let %s stay open for %s per unlock", Label(name), human(d))); err != nil {
		return err
	}
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	cfg.Window = d
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// SetProviders changes what a vault holds, which also changes the network
// rules it gets. It asks for Touch ID, since it can widen what the vault reaches.
func SetProviders(name string, providers []string) error {
	for _, p := range providers {
		if !Providers[p] {
			return fmt.Errorf("unknown provider %q", p)
		}
	}
	if err := Verify(name, fmt.Sprintf("change which plugins %s has and what it can reach", Label(name))); err != nil {
		return err
	}
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	cfg.Providers = providers
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// WriteProviders changes what a vault holds without asking for Touch ID.
// Only for callers that just asked for it themselves (vault.Verify) with a
// prompt naming the change, such as adding a plugin with its install.
func WriteProviders(name string, providers []string) error {
	for _, p := range providers {
		if !Providers[p] {
			return fmt.Errorf("unknown provider %q", p)
		}
	}
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	cfg.Providers = providers
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// Unapprove drops approved host:port entries. It narrows what the vault
// reaches, so it needs no Touch ID.
func Unapprove(name string, hosts []string) error {
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	drop := map[string]bool{}
	for _, h := range hosts {
		drop[h] = true
	}
	var keep []string
	for _, h := range cfg.Approved {
		if !drop[h] {
			keep = append(keep, h)
		}
	}
	cfg.Approved = keep
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// ClearApproved drops every approved host (no Touch ID: it narrows).
func ClearApproved(name string) error {
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	cfg.Approved = nil
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// SetGit changes the Git plugin's setup. Adding an HTTPS host widens what
// the vault reaches, so a change that adds hosts or turns on pushing asks
// for Touch ID with the given reason; anything else is written directly.
func SetGit(name string, g Git, reason string) error {
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	old := cfg.GitOf()
	widens := false
	had := map[string]GitHost{}
	if old.HTTPS {
		for _, h := range old.Hosts {
			had[h.Host] = h
		}
	}
	if g.HTTPS {
		for _, h := range g.Hosts {
			o, ok := had[h.Host]
			if !ok || (h.Push && !o.Push) || h.URL != o.URL || h.Token != o.Token ||
				strings.Join(h.HostPatterns(), ",") != strings.Join(o.HostPatterns(), ",") || len(h.Upstreams) != len(o.Upstreams) {
				widens = true
			}
		}
	}
	if (g.SSH && !old.SSH) || (g.Global && !old.Global) || len(g.Folders) > len(old.Folders) {
		widens = true
	}
	if widens {
		if err := Verify(name, reason); err != nil {
			return err
		}
		if cfg, _, err = load(name); err != nil {
			return err
		}
	}
	cfg.Git = &g
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// Approve adds host:port entries to the vault's network rules after Touch ID.
func Approve(name string, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	reason := fmt.Sprintf("let %s reach %s", Label(name), strings.Join(hosts, ", "))
	if len(reason) > 160 {
		reason = fmt.Sprintf("let %s reach %d new cluster addresses", Label(name), len(hosts))
	}
	if err := Verify(name, reason); err != nil {
		return err
	}
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, h := range cfg.Approved {
		have[h] = true
	}
	for _, h := range hosts {
		if !have[h] {
			cfg.Approved = append(cfg.Approved, h)
			have[h] = true
		}
	}
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}

// SetResources sizes the vault VM. It applies the next time the vault starts.
// It needs no Touch ID: it doesn't change what the vault holds or reaches.
func SetResources(name string, memoryMB, cpus int) error {
	if memoryMB < 512 || memoryMB > 32768 {
		return errors.New("memory must be between 512 MB and 32 GB")
	}
	if cpus < 1 || cpus > 16 {
		return errors.New("CPUs must be between 1 and 16")
	}
	cfg, _, err := load(name)
	if err != nil {
		return err
	}
	cfg.MemoryMB, cfg.CPUs = memoryMB, cpus
	return writeJSON(filepath.Join(vaultDir(name), "vault.json"), cfg)
}
