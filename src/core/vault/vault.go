// Package vault manages vaults on disk. A vault is a folder under ~/.cv/vaults
// holding its config, the Secure Enclave key handle, and its disk key sealed
// to that Secure Enclave key. Nothing here can open a vault without Touch ID.
//
// Milestone 1: the VM is not built yet. Unlock proves the disk key can be
// recovered with Touch ID, opens a time window, and wipes the key again.
package vault

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"time"

	"github.com/dlebee/credential-vault/src/core/seal"
	"github.com/dlebee/credential-vault/src/macos/enclave"
)

// Config is the vault's description. It holds no secrets.
type Config struct {
	Name      string        `json:"name"`
	Created   time.Time     `json:"created"`
	Providers []string      `json:"providers"`
	Window    time.Duration `json:"window"`
	PublicKey []byte        `json:"publicKey"` // Secure Enclave public key
	DiskKey   *seal.Box     `json:"diskKey"`   // sealed to PublicKey
}

// Status is a vault's config plus whether its window is open.
type Status struct {
	Config
	OpenUntil time.Time
}

// Open reports whether the window is open now.
func (s Status) Open() bool { return time.Now().Before(s.OpenUntil) }

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

// Known providers for milestone 1.
var Providers = map[string]bool{"azure-cli": true, "kube-context": true}

// Home is ~/.cv, or $CV_HOME.
func Home() string {
	if h := os.Getenv("CV_HOME"); h != "" {
		return h
	}
	d, _ := os.UserHomeDir()
	return filepath.Join(d, ".cv")
}

func vaultDir(name string) string   { return filepath.Join(Home(), "vaults", name) }
func windowFile(name string) string { return filepath.Join(Home(), "windows", name+".json") }
func aad(name string) []byte        { return []byte("credential-vault:vault:" + name) }

func checkName(name string) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("vault name %q: use lowercase letters, digits and dashes (up to 32)", name)
	}
	return nil
}

// Create makes a new vault: a Touch ID-only Secure Enclave key and a random
// 32-byte disk key sealed to it. No Touch ID prompt is needed to create.
func Create(name string, providers []string, window time.Duration) (*Config, error) {
	if err := checkName(name); err != nil {
		return nil, err
	}
	for _, p := range providers {
		if !Providers[p] {
			return nil, fmt.Errorf("unknown provider %q (supported: azure-cli, kube-context)", p)
		}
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

	key, err := enclave.Create()
	if err != nil {
		return nil, err
	}
	diskKey := make([]byte, 32)
	if _, err := rand.Read(diskKey); err != nil {
		return nil, err
	}
	box, err := seal.Seal(key.PublicKey, diskKey, aad(name))
	seal.Wipe(diskKey)
	if err != nil {
		return nil, err
	}
	cfg := &Config{
		Name: name, Created: time.Now().UTC(), Providers: providers,
		Window: window, PublicKey: key.PublicKey, DiskKey: box,
	}
	if err := os.WriteFile(filepath.Join(dir, "enclave.handle"), key.Handle, 0o600); err != nil {
		return nil, err
	}
	if err := writeJSON(filepath.Join(dir, "vault.json"), cfg); err != nil {
		return nil, err
	}
	ok = true
	return cfg, nil
}

func load(name string) (*Config, *enclave.Key, error) {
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
	h, err := os.ReadFile(filepath.Join(dir, "enclave.handle"))
	if err != nil {
		return nil, nil, err
	}
	return &cfg, &enclave.Key{Handle: h, PublicKey: cfg.PublicKey}, nil
}

// Unlock asks for Touch ID, recovers the disk key, and opens the window for d
// (the vault's default when d is 0). Returns when the window closes.
func Unlock(name string, d time.Duration, requester string) (time.Time, error) {
	cfg, key, err := load(name)
	if err != nil {
		return time.Time{}, err
	}
	if d <= 0 {
		d = cfg.Window
	}
	reason := fmt.Sprintf("unlock vault %s for %s (asked by %s)", name, human(d), requester)
	shared, err := enclave.Agree(key, cfg.DiskKey.Ephemeral, reason)
	if err != nil {
		return time.Time{}, err
	}
	diskKey, err := seal.Open(cfg.DiskKey, cfg.PublicKey, shared, aad(name))
	seal.Wipe(shared)
	if err != nil {
		return time.Time{}, err
	}
	// Milestone 1: no VM to hand the key to yet. Wipe it.
	seal.Wipe(diskKey)

	until := time.Now().Add(d).UTC()
	if err := os.MkdirAll(filepath.Dir(windowFile(name)), 0o700); err != nil {
		return time.Time{}, err
	}
	return until, writeJSON(windowFile(name), map[string]time.Time{"openUntil": until})
}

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
	if d%time.Minute == 0 {
		return fmt.Sprintf("%d minutes", int(d.Minutes()))
	}
	return d.String()
}
