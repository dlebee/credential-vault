package installer

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/core/dirsync"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const (
	indexName    = "installed.json"
	indexVersion = 1
	maxIndex     = 1 << 20
)

// Record is one plugin installed in a vault.
type Record struct {
	// ID is the plugin id.
	ID string
	// Name is the display name from the manifest at install.
	Name string
	// Version is the installed release, without a leading v.
	Version string
	// Vault is the vault.
	Vault string
	// Repository is github.com/owner/repo.
	Repository string
	// Path is the plugin folder inside the repository.
	Path string
	// Tag is the release tag that was installed.
	Tag string
	// Developer is true when the plugin was installed from a local folder.
	// Its id and repository are then only what the folder's manifest
	// says; use [Installer.Official] to ask whether a record is a catalog
	// plugin.
	Developer bool
	// Folder is the absolute development directory. Empty for a repository install.
	Folder string
	// Arch is the CPU the tools were resolved for.
	Arch string
	// Variables are the values recorded at install.
	Variables map[string][]string
	// Optional are the optional tool names that were included, sorted.
	Optional []string
	// Installed is when the record was written, in UTC.
	Installed time.Time
	// Notice is set by the engine, never stored: one sentence for the
	// plugin's tab when this version must be updated to work with this
	// app (Git before 0.2.0). Empty when nothing is needed.
	Notice string `json:",omitempty"`
}

type indexFile struct {
	Version int                     `json:"version"`
	Vault   string                  `json:"vault"`
	Plugins map[string]storedPlugin `json:"plugins"`
	// MAC authenticates the list with the state key (core/statemac).
	MAC string `json:"mac,omitempty"`

	// unverified is set when the list was read before the state key was
	// in memory. It may be shown; it is not saved or used to start anything.
	unverified bool
}

type storedPlugin struct {
	ID         string              `json:"id"`
	Name       string              `json:"name"`
	Version    string              `json:"version"`
	Tag        string              `json:"tag"`
	Repository string              `json:"repository"`
	Path       string              `json:"path,omitempty"`
	Owner      string              `json:"owner"`
	RepoName   string              `json:"repo"`
	RepoID     int64               `json:"repoID,omitempty"`
	Developer  bool                `json:"developer,omitempty"`
	Folder     string              `json:"folder,omitempty"`
	Arch       string              `json:"arch"`
	Variables  map[string][]string `json:"variables,omitempty"`
	Optional   []string            `json:"optional,omitempty"`
	Installed  time.Time           `json:"installed"`
	// Files is the SHA-256 of every file in the version folder.
	Files map[string]string `json:"files,omitempty"`
}

// Installed returns the plugins recorded in vault, sorted by id.
//
// A vault with no plugins returns an empty list. A record whose files
// are missing is an error.
func (ins *Installer) Installed(vault string) ([]Record, error) {
	if err := ins.ready(); err != nil {
		return nil, err
	}
	if err := checkVault(vault); err != nil {
		return nil, err
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(idx.Plugins))
	for id := range idx.Plugins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := make([]Record, 0, len(ids))
	for _, id := range ids {
		rec := idx.Plugins[id]
		dir, err := ins.versionDir(vault, id, rec.Version)
		if err != nil {
			return nil, err
		}
		if _, err := os.Stat(filepath.Join(dir, "cvplugin.yaml")); err != nil {
			return nil, fmt.Errorf("installer: %s %s: %w", vault, id, err)
		}
		out = append(out, rec.view(vault))
	}
	return out, nil
}

func (p storedPlugin) view(vault string) Record {
	return Record{
		ID:         p.ID,
		Name:       p.Name,
		Version:    p.Version,
		Vault:      vault,
		Repository: p.Repository,
		Path:       p.Path,
		Tag:        p.Tag,
		Developer:  p.Developer,
		Folder:     p.Folder,
		Arch:       p.Arch,
		Variables:  copyVars(p.Variables),
		Optional:   append([]string(nil), p.Optional...),
		Installed:  p.Installed.UTC(),
	}
}

func (ins *Installer) lookup(vault, id string) (storedPlugin, bool, error) {
	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return storedPlugin{}, false, err
	}
	rec, ok := idx.Plugins[id]
	return rec, ok, nil
}

func (ins *Installer) pluginsRoot() string {
	return filepath.Join(ins.root, "plugins")
}

func (ins *Installer) vaultDir(vault string) (string, error) {
	if err := checkVault(vault); err != nil {
		return "", err
	}
	dir := filepath.Join(ins.pluginsRoot(), vault)
	if err := within(ins.pluginsRoot(), dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (ins *Installer) pluginDir(vault, id string) (string, error) {
	if err := checkID(id); err != nil {
		return "", err
	}
	parent, err := ins.vaultDir(vault)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(parent, id)
	if err := within(parent, dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (ins *Installer) versionDir(vault, id, version string) (string, error) {
	if err := checkVersion(version); err != nil {
		return "", err
	}
	parent, err := ins.pluginDir(vault, id)
	if err != nil {
		return "", err
	}
	dir := filepath.Join(parent, version)
	if err := within(parent, dir); err != nil {
		return "", err
	}
	return dir, nil
}

func (ins *Installer) indexPath(vault string) (string, error) {
	dir, err := ins.vaultDir(vault)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, indexName), nil
}

func within(root, path string) error {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return fmt.Errorf("installer: path %s: %w", path, err)
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return fmt.Errorf("installer: %s escapes %s", path, root)
	}
	return nil
}

func (ins *Installer) loadIndex(vault string) (*indexFile, error) {
	return ins.loadIndexAs(vault, true)
}

func (ins *Installer) loadIndexAs(vault string, verify bool) (*indexFile, error) {
	path, err := ins.indexPath(vault)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return &indexFile{Version: indexVersion, Vault: vault, Plugins: map[string]storedPlugin{}}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("installer: load %s: %w", vault, err)
	}
	if int64(len(raw)) > maxIndex {
		return nil, fmt.Errorf("installer: load %s: file is larger than %d bytes", vault, maxIndex)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var idx indexFile
	if err := dec.Decode(&idx); err != nil {
		return nil, fmt.Errorf("installer: load %s: %w", vault, err)
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return nil, fmt.Errorf("installer: load %s: extra data after JSON", vault)
		}
		return nil, fmt.Errorf("installer: load %s: %w", vault, err)
	}
	if idx.Version != indexVersion {
		return nil, fmt.Errorf("installer: load %s: version %d is not supported", vault, idx.Version)
	}
	if verify {
		if err := ins.verifyIndex(vault, &idx); err != nil {
			return nil, fmt.Errorf("installer: load %s: %w", vault, err)
		}
	}
	if idx.Vault != vault {
		return nil, fmt.Errorf("installer: load %s: file says vault %s", vault, idx.Vault)
	}
	if idx.Plugins == nil {
		idx.Plugins = map[string]storedPlugin{}
	}
	for id, rec := range idx.Plugins {
		if rec.ID != id {
			return nil, fmt.Errorf("installer: load %s: plugin %s says id %s", vault, id, rec.ID)
		}
		if err := checkID(id); err != nil {
			return nil, fmt.Errorf("installer: load %s: %w", vault, err)
		}
		if err := checkVersion(rec.Version); err != nil {
			return nil, fmt.Errorf("installer: load %s: %s: %w", vault, id, err)
		}
		if rec.Arch != "amd64" && rec.Arch != "arm64" {
			return nil, fmt.Errorf("installer: load %s: %s: arch %q is invalid", vault, id, rec.Arch)
		}
		if rec.Owner == "" || rec.RepoName == "" || rec.Repository == "" || rec.Tag == "" {
			return nil, fmt.Errorf("installer: load %s: %s: incomplete source", vault, id)
		}
		if rec.Developer && rec.Folder == "" {
			return nil, fmt.Errorf("installer: load %s: %s: developer folder is empty", vault, id)
		}
		if rec.Variables == nil {
			rec.Variables = map[string][]string{}
			idx.Plugins[id] = rec
		}
		if rec.Optional == nil {
			rec.Optional = []string{}
			idx.Plugins[id] = rec
		}
	}
	return &idx, nil
}

func (ins *Installer) saveIndex(vault string, idx *indexFile) error {
	path, err := ins.indexPath(vault)
	if err != nil {
		return err
	}
	if err := mkdir0700(filepath.Dir(path)); err != nil {
		return err
	}
	idx.Version = indexVersion
	idx.Vault = vault
	if idx.Plugins == nil {
		idx.Plugins = map[string]storedPlugin{}
	}
	if err := ins.sealIndex(vault, idx); err != nil {
		return err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(idx); err != nil {
		return fmt.Errorf("installer: save %s: %w", vault, err)
	}
	if buf.Len() > maxIndex {
		return fmt.Errorf("installer: save %s: file is larger than %d bytes", vault, maxIndex)
	}
	return writeAtomic(path, buf.Bytes())
}

func (ins *Installer) readIndexBytes(vault string) ([]byte, error) {
	path, err := ins.indexPath(vault)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("installer: load %s: %w", vault, err)
	}
	return raw, nil
}

func (ins *Installer) restoreIndex(vault string, before []byte) error {
	path, err := ins.indexPath(vault)
	if err != nil {
		return err
	}
	if before == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("installer: restore %s: %w", vault, err)
		}
		return syncDir(filepath.Dir(path))
	}
	return writeAtomic(path, before)
}

// writeRelease writes the verified files and the tool lock into a staging
// directory and renames it onto dest.
//
// When replace is false, dest must not exist. When replace is true, dest
// is the live directory of a same-version update: it is moved aside, the
// new directory is renamed into place, and the old directory is returned
// so the caller can delete it after the update commits, or rename it back
// if the update fails.
func (ins *Installer) writeRelease(dest string, files map[string][]byte, sums []byte, lock resolver.Lock, replace bool) (backup string, err error) {
	parent := filepath.Dir(dest)
	if err := mkdir0700(parent); err != nil {
		return "", err
	}
	_, statErr := os.Lstat(dest)
	switch {
	case statErr == nil && !replace:
		return "", fmt.Errorf("installer: %s already exists", dest)
	case statErr == nil && replace:
	case errors.Is(statErr, os.ErrNotExist) && replace:
		return "", fmt.Errorf("installer: %s is missing", dest)
	case errors.Is(statErr, os.ErrNotExist):
	default:
		return "", fmt.Errorf("installer: %s: %w", dest, statErr)
	}
	tmp, err := os.MkdirTemp(parent, ".staging-")
	if err != nil {
		return "", fmt.Errorf("installer: staging: %w", err)
	}
	ok := false
	defer func() {
		if !ok {
			os.RemoveAll(tmp)
		}
	}()
	if err := os.Chmod(tmp, 0o700); err != nil {
		return "", fmt.Errorf("installer: staging: %w", err)
	}
	names := make([]string, 0, len(files)+1)
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if name == LockName {
			return "", fmt.Errorf("installer: release asset %s conflicts with the tool lock", LockName)
		}
		if err := writeFile(filepath.Join(tmp, name), files[name]); err != nil {
			return "", err
		}
	}
	if err := writeFile(filepath.Join(tmp, releases.SumsName), sums); err != nil {
		return "", err
	}
	if err := resolver.Save(filepath.Join(tmp, LockName), lock); err != nil {
		return "", fmt.Errorf("installer: tool lock: %w", err)
	}
	if replace {
		backup = dest + ".bak"
		if err := os.RemoveAll(backup); err != nil {
			return "", fmt.Errorf("installer: backup %s: %w", dest, err)
		}
		if err := os.Rename(dest, backup); err != nil {
			return "", fmt.Errorf("installer: backup %s: %w", dest, err)
		}
	}
	if err := os.Rename(tmp, dest); err != nil {
		if backup != "" {
			_ = os.Rename(backup, dest)
		}
		return "", fmt.Errorf("installer: install %s: %w", dest, err)
	}
	ok = true
	if err := os.Chmod(dest, 0o700); err != nil {
		_ = restoreBackup(dest, backup)
		if backup == "" {
			os.RemoveAll(dest)
		}
		return "", fmt.Errorf("installer: chmod %s: %w", dest, err)
	}
	if err := syncDir(parent); err != nil {
		_ = restoreBackup(dest, backup)
		if backup == "" {
			os.RemoveAll(dest)
		}
		return "", err
	}
	return backup, nil
}

// restoreBackup puts a same-version backup back after a failed update.
func restoreBackup(dest, backup string) error {
	if backup == "" {
		return nil
	}
	if err := os.RemoveAll(dest); err != nil {
		return fmt.Errorf("installer: restore %s: %w", dest, err)
	}
	if err := os.Rename(backup, dest); err != nil {
		return fmt.Errorf("installer: restore %s: %w", dest, err)
	}
	return nil
}

func (ins *Installer) loadInstalled(vault, id string) (*manifest.Manifest, resolver.Lock, storedPlugin, error) {
	rec, found, err := ins.lookup(vault, id)
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, err
	}
	if !found {
		return nil, resolver.Lock{}, storedPlugin{}, fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	dir, err := ins.versionDir(vault, id, rec.Version)
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, err
	}
	raw, err := os.ReadFile(filepath.Join(dir, "cvplugin.yaml"))
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, fmt.Errorf("installer: %s %s: %w", vault, id, err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, fmt.Errorf("installer: %s %s: %w", vault, id, err)
	}
	lock, err := resolver.Load(filepath.Join(dir, LockName))
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, fmt.Errorf("installer: %s %s: %w", vault, id, err)
	}
	return m, lock, rec, nil
}

// installedCopy says how the installed cvplugin.yaml and tool lock of a
// plugin compare with the digests in its installed record.
type installedCopy int

const (
	// copyUnchecked: nothing can be said yet. The installed list was read
	// before the state key was in memory, or the record was made before
	// digests were kept.
	copyUnchecked installedCopy = iota
	// copyChecked: both files are the ones in the checked record.
	copyChecked
	// copyChanged: a file is missing or is not the one in the record.
	copyChanged
)

// checkInstalledCopy compares the installed cvplugin.yaml and tool lock of
// rec with the record's digests. checked says the record itself was
// checked with the state key: without that a match proves nothing, and
// only a difference is reported.
func (ins *Installer) checkInstalledCopy(vault string, rec storedPlugin, checked bool) installedCopy {
	if rec.Files == nil {
		return copyUnchecked
	}
	dir, err := ins.versionDir(vault, rec.ID, rec.Version)
	if err != nil {
		return copyChanged
	}
	for _, name := range []string{"cvplugin.yaml", LockName} {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || rec.Files[name] != Digest(raw) {
			return copyChanged
		}
	}
	if !checked {
		return copyUnchecked
	}
	return copyChecked
}

// loadInstalledForUpdate is loadInstalled for an update's "what is new"
// comparison. The installed manifest and lock are compared with the
// record first. When they were changed on this computer they are not
// used: a nil manifest and an empty lock are returned, so everything the
// new release asks for counts as new.
func (ins *Installer) loadInstalledForUpdate(vault, id string) (*manifest.Manifest, resolver.Lock, storedPlugin, installedCopy, error) {
	ins.mu.Lock()
	idx, err := ins.loadIndex(vault)
	ins.mu.Unlock()
	if err != nil {
		return nil, resolver.Lock{}, storedPlugin{}, copyUnchecked, err
	}
	rec, found := idx.Plugins[id]
	if !found {
		return nil, resolver.Lock{}, storedPlugin{}, copyUnchecked, fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	state := ins.checkInstalledCopy(vault, rec, !idx.unverified)
	if state == copyChanged {
		return nil, resolver.Lock{}, rec, state, nil
	}
	m, lock, rec, err := ins.loadInstalled(vault, id)
	return m, lock, rec, state, err
}

func writeFile(path string, body []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if _, err := f.Write(body); err != nil {
		f.Close()
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	return nil
}

func writeAtomic(path string, raw []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".index-*")
	if err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	tmpName := tmp.Name()
	done := false
	defer func() {
		if !done {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if _, err := tmp.Write(raw); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("installer: write %s: %w", path, err)
	}
	done = true
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("installer: open dir %s: %w", dir, err)
	}
	syncErr := dirsync.Sync(d)
	closeErr := d.Close()
	if syncErr != nil && !ignorableDirSync(syncErr) {
		return fmt.Errorf("installer: sync dir %s: %w", dir, syncErr)
	}
	if closeErr != nil {
		return fmt.Errorf("installer: close dir %s: %w", dir, closeErr)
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
