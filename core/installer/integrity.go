package installer

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"

	"github.com/dlebee/credential-vault/core/statemac"
)

// The installed index (plugins/<vault>/installed.json) and the publisher
// record (plugins/publishers.json) carry a MAC made with the state key.
// Each installed record lists the SHA-256 of every file in the plugin's
// version folder, so the MAC covers plugin.wasm, the daemons,
// cvplugin.yaml, SHA256SUMS and tools.lock too.

func indexFile0(vault string) string { return "plugins/" + vault + "/" + indexName }

const publishersFile = "plugins/" + publishersName

// maxDigestFile bounds one file hashed for the installed record.
const maxDigestFile = 512 << 20

// digestDir returns the SHA-256 of every regular file directly in dir.
func digestDir(dir string) (map[string]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("installer: digests: %w", err)
	}
	out := map[string]string{}
	for _, e := range ents {
		if !e.Type().IsRegular() {
			continue
		}
		info, err := e.Info()
		if err != nil {
			return nil, fmt.Errorf("installer: digests: %w", err)
		}
		if info.Size() > maxDigestFile {
			return nil, fmt.Errorf("installer: digests: %s is larger than %d bytes", e.Name(), maxDigestFile)
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, fmt.Errorf("installer: digests: %w", err)
		}
		out[e.Name()] = Digest(b)
	}
	return out, nil
}

// Digest is the lower-case hex SHA-256 of b.
func Digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// verifyIndex checks idx's MAC. ErrNoKey leaves idx marked unverified.
func (ins *Installer) verifyIndex(vault string, idx *indexFile) error {
	if ins.keys == nil {
		return nil
	}
	err := ins.keys.VerifyJSON(vault, indexFile0(vault), indexFile0(vault), idx, &idx.MAC)
	if errors.Is(err, statemac.ErrNoKey) {
		idx.unverified = true
		return nil
	}
	return err
}

// sealIndex sets idx's MAC. The key must be in memory once MACs are
// adopted: every write follows a Touch ID approval, which puts it there.
func (ins *Installer) sealIndex(vault string, idx *indexFile) error {
	idx.MAC = ""
	if ins.keys == nil {
		return nil
	}
	if idx.unverified {
		return fmt.Errorf("installer: save %s: the installed list was not checked yet: %w", vault, statemac.ErrNoKey)
	}
	if ins.keys.Adopted() && !ins.keys.HasKey() {
		return fmt.Errorf("installer: save %s: %w", vault, statemac.ErrNoKey)
	}
	return ins.keys.SealJSON(context.Background(), indexFile0(vault), idx, &idx.MAC, "Save the plugins of vault "+vault)
}

// Verify checks vault's installed list with the state key. It fails with
// statemac.ErrNoKey when the key is not in memory.
func (ins *Installer) Verify(vault string) error {
	if err := ins.ready(); err != nil {
		return err
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return err
	}
	if idx.unverified {
		return statemac.ErrNoKey
	}
	return nil
}

// Files returns the digest of each file of plugin id's installed version,
// from the checked installed list. It is nil for a record made before
// the installation adopted MACs (only the release's SHA256SUMS can be
// compared then).
func (ins *Installer) Files(vault, id string) (map[string]string, error) {
	if err := ins.ready(); err != nil {
		return nil, err
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return nil, err
	}
	if idx.unverified {
		return nil, statemac.ErrNoKey
	}
	rec, ok := idx.Plugins[id]
	if !ok {
		return nil, fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	if rec.Files == nil {
		if ins.keys != nil && ins.keys.Adopted() {
			return nil, ins.keys.Refuse(vault, indexFile0(vault), statemac.ErrMissing)
		}
		return nil, nil
	}
	out := make(map[string]string, len(rec.Files))
	for k, v := range rec.Files {
		out[k] = v
	}
	return out, nil
}

// RecordFiles replaces plugin id's file digests with what is on disk now
// and writes the installed list with a new MAC. Callers use it only for
// files they have just checked another way (the app's own bundled build).
func (ins *Installer) RecordFiles(vault, id string) error {
	if err := ins.ready(); err != nil {
		return err
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	idx, err := ins.loadIndex(vault)
	if err != nil {
		return err
	}
	rec, ok := idx.Plugins[id]
	if !ok {
		return fmt.Errorf("installer: %s %s: %w", vault, id, ErrNotInstalled)
	}
	dir, err := ins.versionDir(vault, id, rec.Version)
	if err != nil {
		return err
	}
	files, err := digestDir(dir)
	if err != nil {
		return err
	}
	rec.Files = files
	idx.Plugins[id] = rec
	return ins.saveIndex(vault, idx)
}

// Adopt records the digests of every installed plugin of vault as they
// are on disk and MACs the installed list. The key must be in memory.
// The engine calls it only right after a Touch ID approval that asked to
// trust the files as they are.
func (ins *Installer) Adopt(vault string) ([]string, error) {
	if err := ins.ready(); err != nil {
		return nil, err
	}
	if ins.keys == nil || !ins.keys.HasKey() {
		return nil, statemac.ErrNoKey
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	path, err := ins.indexPath(vault)
	if err != nil {
		return nil, err
	}
	if _, err := os.Stat(path); errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	idx, err := ins.loadIndexAs(vault, false)
	if err != nil {
		return nil, err
	}
	ids := make([]string, 0, len(idx.Plugins))
	for id := range idx.Plugins {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		rec := idx.Plugins[id]
		dir, err := ins.versionDir(vault, id, rec.Version)
		if err != nil {
			return nil, err
		}
		files, err := digestDir(dir)
		if err != nil {
			return nil, err
		}
		rec.Files = files
		idx.Plugins[id] = rec
	}
	idx.unverified = false
	if err := ins.saveIndex(vault, idx); err != nil {
		return nil, err
	}
	return []string{indexFile0(vault)}, nil
}

// AdoptPublishers MACs the publisher record as it is. The key must be in
// memory; see Adopt.
func (ins *Installer) AdoptPublishers() ([]string, error) {
	if ins.keys == nil || !ins.keys.HasKey() {
		return nil, statemac.ErrNoKey
	}
	ins.mu.Lock()
	defer ins.mu.Unlock()
	raw, err := os.ReadFile(ins.publishersPath())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("installer: publishers: %w", err)
	}
	var file publisherFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("installer: publishers: %w", err)
	}
	if file.Plugins == nil {
		file.Plugins = map[string]string{}
	}
	if err := ins.savePublishers(file); err != nil {
		return nil, err
	}
	return []string{publishersFile}, nil
}

// Vaults lists the vaults that have an installed list on disk.
func (ins *Installer) Vaults() ([]string, error) {
	ents, err := os.ReadDir(ins.pluginsRoot())
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if !e.IsDir() || checkVault(e.Name()) != nil {
			continue
		}
		if _, err := os.Stat(filepath.Join(ins.pluginsRoot(), e.Name(), indexName)); err == nil {
			out = append(out, e.Name())
		}
	}
	sort.Strings(out)
	return out, nil
}

// recordLock updates rec's digest of the tool lock just written in dir.
// A record made before MACs were adopted gets all its digests.
func (ins *Installer) recordLock(dir string, rec *storedPlugin) error {
	if rec.Files == nil {
		files, err := digestDir(dir)
		if err != nil {
			return err
		}
		rec.Files = files
		return nil
	}
	b, err := os.ReadFile(filepath.Join(dir, LockName))
	if err != nil {
		return fmt.Errorf("installer: tool lock: %w", err)
	}
	rec.Files[LockName] = Digest(b)
	return nil
}
