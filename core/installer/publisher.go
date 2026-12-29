package installer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/dlebee/credential-vault/core/statemac"
)

// OfficialRepository is the repository reserved for the catalog plugin ids.
const OfficialRepository = "github.com/dlebee/credential-vault"

// publishersName is the per-Mac record of which repository first installed
// each plugin id. It lives under <root>/plugins/.
const publishersName = "publishers.json"

// reservedIDs are the catalog plugin ids. They belong to OfficialRepository
// even before the first install. Keep this list in step with
// core/bridge OfficialCatalog.
var reservedIDs = map[string]struct{}{
	"kubernetes":   {},
	"azure-cli":    {},
	"github-cli":   {},
	"git":          {},
	"digitalocean": {},
	"linode":       {},
	"wrangler":     {},
	"ssh":          {},
	"kevaso":       {},
	"kevaso-admin": {},
}

type publisherFile struct {
	Version int               `json:"version"`
	Plugins map[string]string `json:"plugins"`
	// MAC authenticates the record with the state key (core/statemac).
	MAC string `json:"mac,omitempty"`
}

func reservedRepo(id string) (string, bool) {
	if _, ok := reservedIDs[id]; ok {
		return OfficialRepository, true
	}
	return "", false
}

func (ins *Installer) publishersPath() string {
	return filepath.Join(ins.root, "plugins", publishersName)
}

// loadPublishers reads the record and checks its MAC. Before the state
// key is in memory the record is read unchecked when advisory is set
// (planning); writers and Apply always check it.
func (ins *Installer) loadPublishers() (publisherFile, error) {
	return ins.loadPublishersAs(false)
}

func (ins *Installer) loadPublishersAs(advisory bool) (publisherFile, error) {
	path := ins.publishersPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return publisherFile{Version: 1, Plugins: map[string]string{}}, nil
		}
		return publisherFile{}, fmt.Errorf("installer: publishers: %w", err)
	}
	var file publisherFile
	if err := json.Unmarshal(raw, &file); err != nil {
		return publisherFile{}, fmt.Errorf("installer: publishers: %w", err)
	}
	if ins.keys != nil {
		err := ins.keys.VerifyJSON("", publishersFile, publishersFile, &file, &file.MAC)
		if errors.Is(err, statemac.ErrNoKey) && !advisory {
			return publisherFile{}, fmt.Errorf("installer: publishers: %w", err)
		}
		if err != nil && !errors.Is(err, statemac.ErrNoKey) {
			return publisherFile{}, fmt.Errorf("installer: publishers: %w", err)
		}
	}
	if file.Plugins == nil {
		file.Plugins = map[string]string{}
	}
	if file.Version == 0 {
		file.Version = 1
	}
	return file, nil
}

func (ins *Installer) savePublishers(file publisherFile) error {
	if file.Plugins == nil {
		file.Plugins = map[string]string{}
	}
	file.Version = 1
	file.MAC = ""
	if ins.keys != nil {
		if ins.keys.Adopted() && !ins.keys.HasKey() {
			return fmt.Errorf("installer: publishers: %w", statemac.ErrNoKey)
		}
		if err := ins.keys.SealJSON(context.Background(), publishersFile, &file, &file.MAC, "Save the plugin publishers"); err != nil {
			return fmt.Errorf("installer: publishers: %w", err)
		}
	}
	raw, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return fmt.Errorf("installer: publishers: %w", err)
	}
	raw = append(raw, '\n')
	path := ins.publishersPath()
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return fmt.Errorf("installer: publishers: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("installer: publishers: %w", err)
	}
	return nil
}

// checkPublisher refuses a plugin id that is reserved for another
// repository, or that this Mac already installed from a different one.
func (ins *Installer) checkPublisher(id, repository string) error {
	repository = strings.TrimSpace(repository)
	if want, ok := reservedRepo(id); ok && !strings.EqualFold(repository, want) {
		return fmt.Errorf("installer: plugin id %s is reserved for %s, not %s: %w", id, want, repository, ErrPublisher)
	}
	file, err := ins.loadPublishersAs(true)
	if err != nil {
		return err
	}
	got, ok := file.Plugins[id]
	if !ok || got == "" {
		return nil
	}
	if strings.EqualFold(got, repository) {
		return nil
	}
	return fmt.Errorf("installer: plugin id %s is already installed from %s, not %s: %w", id, got, repository, ErrPublisher)
}

// recordPublisher remembers the repository that first installed id.
// A later call with the same repository is a no-op. A different
// repository is refused by checkPublisher before Apply writes.
func (ins *Installer) recordPublisher(id, repository string) error {
	file, err := ins.loadPublishers()
	if err != nil {
		return err
	}
	if got, ok := file.Plugins[id]; ok && got != "" {
		if strings.EqualFold(got, repository) {
			return nil
		}
		return fmt.Errorf("installer: plugin id %s is already installed from %s, not %s: %w", id, got, repository, ErrPublisher)
	}
	file.Plugins[id] = repository
	return ins.savePublishers(file)
}
