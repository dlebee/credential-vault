package bridge

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/onepassword"
	"github.com/dlebee/credential-vault/core/statemac"
)

// Settings is the app-wide preferences the engine does not store.
type Settings struct {
	General GeneralSettings `json:"general"`
	Buddy   BuddySettings   `json:"buddy"`
	Catalog CatalogSettings `json:"catalog"`
	// Integrations connect the app to other programs on this computer.
	Integrations IntegrationSettings `json:"integrations"`
}

// IntegrationSettings matches the Integrations settings screen. Everything
// is off until the person turns it on.
type IntegrationSettings struct {
	OnePassword OnePasswordSettings `json:"onePassword"`
}

// OnePasswordSettings is the 1Password integration. The file carries no MAC
// for it: turning it on reads nothing. Each read still needs a reference
// given in the app's own prompt and an approval that names the item.
type OnePasswordSettings struct {
	On bool `json:"on"`
	// Account is the sign-in address or ID to read from, or "" for the
	// only one.
	Account string `json:"account"`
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
	Size         string `json:"size"`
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
			Size:         "normal",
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
//
// Turning the development folder on asks Touch ID in the app, so the file
// carries a MAC for it made with the state key (core/statemac). An edit
// that turns it on without that MAC is refused: the folder counts as off.
type FileSettings struct {
	path string
	mu   sync.Mutex
	keys *statemac.Keyring
}

// settingsIntegrity is stored beside the settings in the same file.
type settingsIntegrity struct {
	// DeveloperFolder authenticates catalog.developerFolder being on.
	DeveloperFolder string `json:"developerFolder,omitempty"`
}

const settingsRel = "settings.json"

func devFolderData() []byte { return statemac.Fields("catalog.developerFolder=true") }

// SetKeys authenticates the development-folder switch with k from now on.
// The app passes the engine's keyring right after the engine starts.
func (f *FileSettings) SetKeys(k *statemac.Keyring) {
	if f == nil || k == nil {
		return
	}
	f.mu.Lock()
	f.keys = k
	f.mu.Unlock()
	k.AddAdopter(f.adopt)
}

func (f *FileSettings) read() (Settings, settingsIntegrity, error) {
	raw, err := os.ReadFile(f.path)
	if err != nil {
		return Settings{}, settingsIntegrity{}, err
	}
	if len(raw) > 64<<10 {
		return Settings{}, settingsIntegrity{}, errors.New("bridge: settings file too large")
	}
	s := DefaultSettings()
	if err := json.Unmarshal(raw, &s); err != nil {
		return Settings{}, settingsIntegrity{}, err
	}
	var extra struct {
		Integrity settingsIntegrity `json:"integrity"`
	}
	_ = json.Unmarshal(raw, &extra)
	return s, extra.Integrity, nil
}

func (f *FileSettings) write(s Settings, in settingsIntegrity) error {
	type fileForm struct {
		Settings
		Integrity *settingsIntegrity `json:"integrity,omitempty"`
	}
	form := fileForm{Settings: s}
	if in.DeveloperFolder != "" {
		form.Integrity = &in
	}
	raw, err := json.MarshalIndent(form, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, f.path)
}

// devFolderErr checks the MAC of the development folder being on: nil,
// statemac.ErrNoKey (not checked yet), or a reported refusal.
func (f *FileSettings) devFolderErr(in settingsIntegrity) error {
	if f.keys == nil {
		return nil
	}
	return f.keys.Verify("", settingsRel+" (development folder)", settingsRel+"#developerFolder", devFolderData(), in.DeveloperFolder)
}

// CheckDeveloperFolder makes sure installing from a folder is on and
// authenticated, asking Touch ID first when the state key is not in
// memory yet.
func (f *FileSettings) CheckDeveloperFolder(ctx context.Context) error {
	if f == nil {
		return errors.New("bridge: nil settings")
	}
	f.mu.Lock()
	keys := f.keys
	f.mu.Unlock()
	if keys != nil && !keys.HasKey() {
		if err := keys.Ensure(ctx, "Install a plugin from a development folder"); err != nil {
			return err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	s, in, err := f.read()
	if err != nil {
		return err
	}
	if !s.Catalog.DeveloperFolder {
		return errf("installing from a folder is off")
	}
	return f.devFolderErr(in)
}

func (f *FileSettings) adopt() ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	s, in, err := f.read()
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	if !s.Catalog.DeveloperFolder {
		return nil, nil
	}
	mac, err := f.keys.Sum(settingsRel+"#developerFolder", devFolderData())
	if err != nil {
		return nil, err
	}
	in.DeveloperFolder = mac
	if err := f.write(s, in); err != nil {
		return nil, err
	}
	return []string{settingsRel}, nil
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
	s, in, err := f.read()
	if err != nil {
		return Settings{}, err
	}
	if !onepassword.ValidAccount(s.Integrations.OnePassword.Account) {
		// Only a hand-made edit gets here: 1Password is off then, and the
		// other settings still count.
		s.Integrations.OnePassword = OnePasswordSettings{}
	}
	if err := validateSettings(s); err != nil {
		return Settings{}, err
	}
	if s.Catalog.DeveloperFolder {
		// A refused switch reads as off. Not checked yet (no key in
		// memory) reads as on; installing from a folder checks it again.
		if err := f.devFolderErr(in); err != nil && !errors.Is(err, statemac.ErrNoKey) {
			s.Catalog.DeveloperFolder = false
		}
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
	f.mu.Lock()
	keys := f.keys
	_, prev, _ := f.read()
	f.mu.Unlock()
	var in settingsIntegrity
	if s.Catalog.DeveloperFolder && keys != nil {
		// Keep a MAC that checks out (or cannot be checked yet); make a new
		// one otherwise. The app asked Touch ID before turning it on, which
		// put the state key in memory.
		err := keys.Check(settingsRel+"#developerFolder", devFolderData(), prev.DeveloperFolder)
		if prev.DeveloperFolder != "" && (err == nil || errors.Is(err, statemac.ErrNoKey)) {
			in.DeveloperFolder = prev.DeveloperFolder
		} else {
			mac, err := keys.Seal(context.Background(), settingsRel+"#developerFolder", devFolderData(), "Turn on installing plugins from a development folder")
			if err != nil {
				return err
			}
			in.DeveloperFolder = mac
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.write(s, in)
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
	switch s.Buddy.Size {
	case "normal", "slim":
	default:
		return errf("invalid buddy size")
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
	if !onepassword.ValidAccount(s.Integrations.OnePassword.Account) {
		return errf("that is not a 1Password sign-in address, such as my-team.1password.com")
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
