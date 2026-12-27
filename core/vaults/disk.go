package vaults

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/core/dirsync"
	"github.com/dlebee/credential-vault/core/ports/sealer"
)

// fileVersion is the format where the Touch ID key wraps the master key.
// ruleVersion is the format where the installation's unlock rule (rule.go)
// splits the master key over its unlock methods. Only identity.json
// differs: vault.json, each vault's disk key sealed by the master key, and
// the recovery record are the same in both.
const (
	fileVersion = 1
	ruleVersion = 2
)

func identityPath(root string) string { return filepath.Join(root, "identity.json") }
func vaultsDir(root string) string    { return filepath.Join(root, "vaults") }
func vaultDir(root, name string) string {
	return filepath.Join(root, "vaults", name)
}
func vaultPath(root, name string) string {
	return filepath.Join(vaultDir(root, name), "vault.json")
}

// identityDisk is the shared sign-in. It holds wrapped keys, never plaintext.
//
// Version 1 has Sealer and Master: the Touch ID key and the master key it
// wraps. Version 2 has Methods (the registered unlock methods), Rule (the
// master key split over them) and Check (binds the rebuilt key). Recovery
// wraps the master key in both versions, so the same 12 words keep working.
type identityDisk struct {
	Version  int          `json:"version"`
	Created  time.Time    `json:"created"`
	Sealer   keyRefDisk   `json:"sealer,omitzero"`
	Master   []byte       `json:"master,omitempty"`
	Recovery recoveryDisk `json:"recovery"`
	// StateMark is set once the installation MACs its state files (see
	// core/statemac). Absent on an installation made before that.
	StateMark string `json:"stateMark,omitempty"`
	// RuleMAC is the rule record: a MAC, made with the state key, of what
	// decides which methods open the master key (see rulerecord.go).
	RuleMAC string `json:"ruleMac,omitempty"`

	Methods []MethodRecord `json:"methods,omitempty"`
	Rule    *ruleDisk      `json:"rule,omitempty"`
	Check   []byte         `json:"check,omitempty"`
	// Primary is the method id asked by default (see [Manager.SetPrimary]).
	// It is a preference, not part of the rule: it never changes K or
	// which methods can answer, only which one is asked first. Empty means
	// the rule's own order.
	Primary string `json:"primary,omitempty"`
	// PreferredKey is the security key asked first when security keys answer
	// (see [Manager.SetPreferredKey]); empty means the first key added.
	PreferredKey string `json:"preferredKey,omitempty"`
}

func (id *identityDisk) ruled() bool { return id != nil && id.Version == ruleVersion }

// keyRefDisk mirrors sealer.KeyRef so this file does not need the sealer
// type in the JSON helper. The manager converts at the boundary.
type keyRefDisk struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	// PublicKey is the public key of a sealer key (Touch ID, Mac
	// password), as the sealer returned it when the key was made. Sealing
	// for the method goes to this key and no other. Empty for methods
	// without one, and for records written before it was kept.
	PublicKey string `json:"publicKey,omitempty"`
}

func (r keyRefDisk) ref() sealer.KeyRef {
	return sealer.KeyRef{ID: r.ID, Label: r.Label, PublicKey: r.PublicKey}
}

// refDisk is the stored form of a key the sealer just made.
func refDisk(ref sealer.KeyRef) keyRefDisk {
	return keyRefDisk{ID: ref.ID, Label: ref.Label, PublicKey: ref.PublicKey}
}

// recoveryDisk is the master key wrapped by the recovery code.
// Salt is the HKDF salt. Blob is the AES-GCM seal (CVK1).
type recoveryDisk struct {
	Created time.Time `json:"created"`
	Salt    []byte    `json:"salt"`
	Blob    []byte    `json:"blob"`
}

type vaultDisk struct {
	Version   int       `json:"version"`
	Name      string    `json:"name"`
	Label     string    `json:"label,omitempty"`
	Created   time.Time `json:"created"`
	MemoryMB  int       `json:"memoryMB"`
	CPUs      int       `json:"cpus"`
	UnlockFor string    `json:"unlockFor"`
	// Shells is true when the owner allowed interactive shells in this
	// vault. Absent means false.
	Shells  bool   `json:"shells,omitempty"`
	DiskKey []byte `json:"diskKey"`
	// WindowMAC authenticates the unlock window; ShellsMAC authenticates
	// shells being on. Both are made with the state key (core/statemac).
	WindowMAC string `json:"windowMac,omitempty"`
	ShellsMAC string `json:"shellsMac,omitempty"`
}

type storedVault struct {
	Name      string
	Label     string
	Created   time.Time
	MemoryMB  int
	CPUs      int
	UnlockFor time.Duration
	Shells    bool
	DiskKey   []byte
	WindowMAC string
	ShellsMAC string
}

func ensureTree(root string) error {
	for _, p := range []string{root, vaultsDir(root), filepath.Join(root, "audit")} {
		if err := mkdir0700(p); err != nil {
			return err
		}
	}
	return nil
}

func mkdir0700(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("vaults: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("vaults: chmod %s: %w", dir, err)
	}
	return nil
}

func loadIdentity(root string) (*identityDisk, error) {
	b, err := os.ReadFile(identityPath(root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vaults: read identity: %w", err)
	}
	var id identityDisk
	if err := json.Unmarshal(b, &id); err != nil {
		return nil, fmt.Errorf("vaults: identity: %w", err)
	}
	switch id.Version {
	case fileVersion:
		if id.Sealer.ID == "" || id.Sealer.Label == "" || len(id.Master) == 0 {
			return nil, errors.New("vaults: identity is missing the sign-in key")
		}
	case ruleVersion:
		if err := id.Rule.validate(); err != nil {
			return nil, err
		}
		if len(id.Check) == 0 || len(id.Master) != 0 {
			return nil, errors.New("vaults: identity's unlock rule is incomplete")
		}
		for _, ids := range id.Rule.methodIDs() {
			for _, mid := range ids {
				if _, ok := findMethod(id.Methods, mid); !ok {
					return nil, fmt.Errorf("vaults: unlock rule names unknown method %q", mid)
				}
			}
		}
	default:
		return nil, fmt.Errorf("vaults: identity version %d is not supported", id.Version)
	}
	if len(id.Recovery.Salt) == 0 || len(id.Recovery.Blob) == 0 {
		return nil, errors.New("vaults: identity is missing the recovery record")
	}
	return &id, nil
}

func storeIdentity(root string, id *identityDisk) error {
	if id == nil {
		return errors.New("vaults: nil identity")
	}
	if id.Version == 0 {
		id.Version = fileVersion
	}
	id.Created = id.Created.UTC()
	id.Recovery.Created = id.Recovery.Created.UTC()
	if err := ensureTree(root); err != nil {
		return err
	}
	return writeJSON(identityPath(root), id)
}

func loadVault(root, name string) (storedVault, error) {
	dir := vaultDir(root, name)
	info, err := os.Stat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return storedVault{}, fmt.Errorf("vaults: %s: %w", name, ErrNotFound)
	}
	if err != nil {
		return storedVault{}, fmt.Errorf("vaults: %s: %w", name, err)
	}
	if !info.IsDir() {
		return storedVault{}, fmt.Errorf("vaults: %s is not a directory", name)
	}
	b, err := os.ReadFile(vaultPath(root, name))
	if errors.Is(err, os.ErrNotExist) {
		return storedVault{}, fmt.Errorf("vaults: %s: directory has no vault.json: %w", name, ErrExists)
	}
	if err != nil {
		return storedVault{}, fmt.Errorf("vaults: %s: %w", name, err)
	}
	var disk vaultDisk
	if err := json.Unmarshal(b, &disk); err != nil {
		return storedVault{}, fmt.Errorf("vaults: %s: vault.json: %w", name, err)
	}
	if disk.Version != fileVersion {
		return storedVault{}, fmt.Errorf("vaults: %s: vault.json version %d is not supported", name, disk.Version)
	}
	if disk.Name != name {
		return storedVault{}, fmt.Errorf("vaults: %s: vault.json is named %q", name, disk.Name)
	}
	d, err := time.ParseDuration(disk.UnlockFor)
	if err != nil || !allowedUnlock(d) {
		return storedVault{}, fmt.Errorf("vaults: %s: unlock window %q: %w", name, disk.UnlockFor, ErrWindow)
	}
	if disk.MemoryMB < MinMemoryMB || disk.MemoryMB > MaxMemoryMB || disk.CPUs < MinCPUs || disk.CPUs > MaxCPUs {
		return storedVault{}, fmt.Errorf("vaults: %s: resources: %w", name, ErrOptions)
	}
	if len(disk.DiskKey) == 0 {
		return storedVault{}, fmt.Errorf("vaults: %s: missing disk key: %w", name, ErrSealed)
	}
	label := disk.Label
	if checkLabel(label) != nil {
		label = ""
	}
	return storedVault{
		Name:      disk.Name,
		Label:     label,
		Created:   disk.Created,
		MemoryMB:  disk.MemoryMB,
		CPUs:      disk.CPUs,
		UnlockFor: d,
		Shells:    disk.Shells,
		DiskKey:   disk.DiskKey,
		WindowMAC: disk.WindowMAC,
		ShellsMAC: disk.ShellsMAC,
	}, nil
}

func storeVault(root string, v storedVault) error {
	if err := mkdir0700(vaultDir(root, v.Name)); err != nil {
		return err
	}
	disk := vaultDisk{
		Version:   fileVersion,
		Name:      v.Name,
		Label:     v.Label,
		Created:   v.Created.UTC(),
		MemoryMB:  v.MemoryMB,
		CPUs:      v.CPUs,
		UnlockFor: v.UnlockFor.String(),
		Shells:    v.Shells,
		DiskKey:   v.DiskKey,
		WindowMAC: v.WindowMAC,
		ShellsMAC: v.ShellsMAC,
	}
	if !v.Shells {
		disk.ShellsMAC = ""
	}
	return writeJSON(vaultPath(root, v.Name), &disk)
}

func listNames(root string) ([]string, error) {
	ents, err := os.ReadDir(vaultsDir(root))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("vaults: list: %w", err)
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		if !e.IsDir() || !validName(e.Name()) {
			continue
		}
		names = append(names, e.Name())
	}
	sort.Strings(names)
	return names, nil
}

func writeJSON(path string, v any) error {
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(v); err != nil {
		return fmt.Errorf("vaults: encode %s: %w", filepath.Base(path), err)
	}
	return writeAtomic(path, buf.Bytes())
}

// writeAtomic replaces path by writing a temporary file in the same
// directory, syncing it, and renaming it over path. The file mode is 0600.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := mkdir0700(dir); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-")
	if err != nil {
		return fmt.Errorf("vaults: temp file in %s: %w", dir, err)
	}
	tmp := f.Name()
	committed := false
	defer func() {
		if !committed {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err := f.Chmod(0o600); err != nil {
		return fmt.Errorf("vaults: chmod temp: %w", err)
	}
	if err := writeFull(f, data); err != nil {
		return fmt.Errorf("vaults: write %s: %w", filepath.Base(path), err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("vaults: sync %s: %w", filepath.Base(path), err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("vaults: close %s: %w", filepath.Base(path), err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("vaults: rename %s: %w", filepath.Base(path), err)
	}
	committed = true
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("vaults: chmod %s: %w", filepath.Base(path), err)
	}
	return syncDir(dir)
}

func writeFull(f *os.File, b []byte) error {
	for len(b) > 0 {
		n, err := f.Write(b)
		if n > 0 {
			b = b[n:]
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("vaults: open dir %s: %w", dir, err)
	}
	syncErr := dirsync.Sync(d)
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("vaults: sync dir %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("vaults: close dir %s: %w", dir, closeErr)
	}
	return nil
}

func ignorableDirSync(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	return errno == syscall.EINVAL || errno == syscall.EPERM
}
