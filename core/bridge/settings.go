package bridge

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Settings is the app-wide preferences the engine does not store.
type Settings struct {
	General GeneralSettings `json:"general"`
	Buddy   BuddySettings   `json:"buddy"`
	Catalog CatalogSettings `json:"catalog"`
}

// GeneralSettings matches the General settings screen.
type GeneralSettings struct {
	LockOnSleep  bool   `json:"lockOnSleep"`
	MaxUnlock    string `json:"maxUnlock"`
	StartAtLogin bool   `json:"startAtLogin"`
	Appearance   string `json:"appearance"`
	MenuBar      bool   `json:"menuBar"`
}

// BuddySettings matches the Vault buddy settings screen.
type BuddySettings struct {
	Show         string `json:"show"`
	Vaults       string `json:"vaults"`
	KeepOpenAdds string `json:"keepOpenAdds"`
	RemindBefore string `json:"remindBefore"`
	Notify       bool   `json:"notify"`
}

// CatalogSettings holds plugin-source preferences that live on the catalog screen.
type CatalogSettings struct {
	CheckUpdates    string `json:"checkUpdates"`
	InstallUpdates  string `json:"installUpdates"`
	DeveloperFolder bool   `json:"developerFolder"`
}

// SettingsStore reads and writes [Settings].
type SettingsStore interface {
	Get() (Settings, error)
	Put(Settings) error
}

// DefaultSettings returns the first-run values from the approved screens.
func DefaultSettings() Settings {
	return Settings{
		General: GeneralSettings{
			LockOnSleep:  true,
			MaxUnlock:    "8h",
			StartAtLogin: true,
			Appearance:   "dark",
			MenuBar:      true,
		},
		Buddy: BuddySettings{
			Show:         "always",
			Vaults:       "all",
			KeepOpenAdds: "15m",
			RemindBefore: "2m",
			Notify:       false,
		},
		Catalog: CatalogSettings{
			CheckUpdates:    "daily",
			InstallUpdates:  "ask",
			DeveloperFolder: false,
		},
	}
}

// MemorySettings is an in-process [SettingsStore].
type MemorySettings struct {
	mu sync.Mutex
	s  Settings
}

// NewMemorySettings returns a store holding [DefaultSettings].
func NewMemorySettings() *MemorySettings {
	return &MemorySettings{s: DefaultSettings()}
}

// Get implements [SettingsStore].
func (m *MemorySettings) Get() (Settings, error) {
	if m == nil {
		return Settings{}, errors.New("bridge: nil settings")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.s, nil
}

// Put implements [SettingsStore].
func (m *MemorySettings) Put(s Settings) error {
	if m == nil {
		return errors.New("bridge: nil settings")
	}
	if err := validateSettings(s); err != nil {
		return err
	}
	m.mu.Lock()
	m.s = s
	m.mu.Unlock()
	return nil
}

// FileSettings stores settings as JSON under an absolute directory.
type FileSettings struct {
	path string
	mu   sync.Mutex
}

// OpenFileSettings reads dir/settings.json, or creates it with defaults.
func OpenFileSettings(dir string) (*FileSettings, error) {
	if dir == "" || !filepath.IsAbs(dir) {
		return nil, errors.New("bridge: settings dir must be an absolute path")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	f := &FileSettings{path: filepath.Join(dir, "settings.json")}
	if _, err := os.Stat(f.path); err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		if err := f.Put(DefaultSettings()); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// Get implements [SettingsStore]. Unknown fields from an older file
// (lockOnQuit, paired) are ignored so a rewrite can load the previous file.
func (f *FileSettings) Get() (Settings, error) {
	if f == nil {
		return Settings{}, errors.New("bridge: nil settings")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return Settings{}, err
	}
	if len(raw) > 64<<10 {
		return Settings{}, errors.New("bridge: settings file too large")
	}
	s := DefaultSettings()
	if err := json.Unmarshal(raw, &s); err != nil {
		return Settings{}, err
	}
	if err := validateSettings(s); err != nil {
		return Settings{}, err
	}
	return s, nil
}

// Put implements [SettingsStore].
func (f *FileSettings) Put(s Settings) error {
	if f == nil {
		return errors.New("bridge: nil settings")
	}
	if err := validateSettings(s); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

func validateSettings(s Settings) error {
	switch s.General.MaxUnlock {
	case "1h", "8h", "24h":
	default:
		return errf("invalid max unlock")
	}
	switch s.General.Appearance {
	case "dark", "light", "system":
	default:
		return errf("invalid appearance")
	}
	switch s.Buddy.Show {
	case "always", "open", "never":
	default:
		return errf("invalid buddy show")
	}
	switch s.Buddy.Vaults {
	case "all", "open":
	default:
		return errf("invalid buddy vaults")
	}
	switch s.Buddy.KeepOpenAdds {
	case "5m", "15m", "1h":
	default:
		return errf("invalid keep-open duration")
	}
	switch s.Buddy.RemindBefore {
	case "2m", "5m", "off":
	default:
		return errf("invalid reminder")
	}
	switch s.Catalog.CheckUpdates {
	case "daily", "weekly", "never":
	default:
		return errf("invalid update check")
	}
	switch s.Catalog.InstallUpdates {
	case "ask", "quiet":
	default:
		return errf("invalid install updates")
	}
	return nil
}

func parseMaxUnlock(s string) time.Duration {
	d, err := time.ParseDuration(s)
	if err != nil {
		return 8 * time.Hour
	}
	return d
}

func parseRemindBefore(s string) time.Duration {
	if s == "off" || s == "" {
		return 0
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 2 * time.Minute
	}
	return d
}
