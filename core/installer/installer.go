// Package installer installs, updates, and removes plugins in a vault.
//
// A plugin arrives as a GitHub release or, in development, as a local
// folder laid out the same way: cvplugin.yaml, the assets it names, and
// SHA256SUMS. Plan fetches that release, checks it, resolves tools, and
// returns what the Add-to-a-vault screen shows. Apply needs Touch ID and
// writes the files under <root>/plugins/<vault>/<id>/<version>/. Update
// plans the newest release and diffs it against the installed one. Remove
// needs Touch ID and drops the files and the plugin's rules.
//
// This package does not push files into the vault and does not import a
// fakes package. Tests point releases and tool sources at local servers.
package installer

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/statemac"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// LockName is the tool lock written beside the release files.
const LockName = "tools.lock"

// Audit event kinds. Fields carry versions and hosts. They do not carry
// secrets or the Touch ID sentence.
const (
	// EventInstall is appended after a plugin is installed.
	EventInstall = "plugin.install"
	// EventUpdate is appended after a plugin is updated.
	EventUpdate = "plugin.update"
	// EventRemove is appended after a plugin is removed.
	EventRemove = "plugin.remove"
)

// Sentinel errors. Callers wrap them with context; use errors.Is.
var (
	// ErrNotApproved means a biometric prompt finished without approval.
	// Nothing was installed, updated, or removed.
	ErrNotApproved = errors.New("not approved")
	// ErrInstalled means the vault already has that plugin. Update it
	// instead of installing it again.
	ErrInstalled = errors.New("plugin is already installed")
	// ErrNotInstalled means the vault has no such plugin.
	ErrNotInstalled = errors.New("plugin is not installed")
	// ErrCurrent means Update found nothing newer and nothing changed.
	ErrCurrent = errors.New("already the newest version")
	// ErrOlder means the release is older than the installed plugin.
	// A downgrade is refused.
	ErrOlder = errors.New("release is older than the installed plugin")
	// ErrRepository means the manifest's repository or path does not
	// match the source the release was read from.
	ErrRepository = errors.New("repository does not match")
	// ErrPublisher means this plugin id is reserved for another
	// repository, or this Mac already installed it from a different one.
	ErrPublisher = errors.New("plugin id belongs to another repository")
	// ErrDigest means a manifest asset digest does not match the file
	// SHA256SUMS verified.
	ErrDigest = errors.New("asset digest does not match")
	// ErrMutable means a GitHub release was not marked immutable.
	// A development folder is not checked for that flag.
	ErrMutable = errors.New("release is mutable")
	// ErrAppTooOld means the release's manifest asks for a newer
	// Credential Vault (minApp) than the one running.
	ErrAppTooOld = errors.New("needs a newer Credential Vault")
	// ErrConflict means the vault changed while the new release was
	// being read or while Touch ID was up. Nothing from that call was
	// written.
	ErrConflict = errors.New("vault changed while preparing the install")
	// ErrFolderOff means a plugin was to be read from a development
	// folder and installing from a folder is off, or could not be
	// checked.
	ErrFolderOff = errors.New("installing from a folder is off")
	// ErrUsed means Apply was called on a plan that was already applied.
	ErrUsed = errors.New("plan already applied")
)

var (
	vaultNameRE = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	pluginIDRE  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)
)

// LogFunc returns the open audit log for a vault.
//
// Return the same *audit.Log the rules store uses for that vault. Two
// Logs on one directory are not safe; see core/audit.
type LogFunc func(vault string) (*audit.Log, error)

// Config opens an Installer.
type Config struct {
	// Root is the directory that holds plugins/<vault>/<id>/<version>/.
	// The app uses ~/.cv. It is created if missing.
	Root string
	// Approver asks for Touch ID. Required.
	Approver biometric.Approver
	// Rules records the plugin's network rules. Required.
	// ApplyInstall and RemovePlugin do not prompt; this installer does.
	Rules *rules.Store
	// Logs returns the audit log for a vault. Required.
	Logs LogFunc
	// Arch is the vault CPU, "arm64" or "amd64". Required.
	// Each daemon must ship <daemon>-linux-<arch>.
	Arch string
	// Sources resolves tool ranges. Nil uses the public tool sites.
	// Tests point this at local servers.
	Sources *toolsrc.Resolver
	// Releases updates a plugin that was installed from a repository.
	// A development folder is re-read from the path recorded at install.
	// Nil is allowed when every plugin comes from a folder; Update of a
	// repository plugin then fails.
	Releases releases.Source
	// QuietUpdates applies an update that asks for nothing new without
	// Touch ID. An update that adds a host, a tool, a daemon, a channel,
	// an export, or turns dynamic on still prompts. False is the default.
	QuietUpdates bool
	// Clock stamps the installed record. Nil uses time.Now.
	Clock func() time.Time
	// Keys authenticates the installed lists and the publisher record
	// (core/statemac). Nil writes and reads them without MACs.
	Keys *statemac.Keyring
	// AppVersion is the running Credential Vault release, such as 0.9.0.
	// A release whose manifest sets a newer minApp is refused by Plan and
	// Update. Empty or "dev" (a development build) skips that check.
	//
	// Any other value is a release build. A release build refuses a
	// development folder whose manifest uses a catalog plugin id, and
	// refuses to update from a folder when FolderAllowed is nil.
	AppVersion string
	// FolderAllowed returns nil when installing from a development folder
	// is on: the app's switch, checked with the state key. Plan and
	// Update call it before they read a folder, so a plugin installed
	// from a folder is not read from it again after the switch is turned
	// off. It may ask for an approval to get the state key.
	FolderAllowed func(ctx context.Context) error
}

// Installer installs, updates, and removes plugins under one root.
//
// An Installer is safe for concurrent use. Apply, Update, and Remove do
// not hold the lock while Touch ID is up. A callback may call Installed
// or Plan. It must not call Apply, Update, or Remove: those prompt again.
type Installer struct {
	mu       sync.Mutex
	root     string
	approver biometric.Approver
	rules    *rules.Store
	logs     LogFunc
	arch     string
	sources  *toolsrc.Resolver
	releases releases.Source
	quiet    bool
	clock    func() time.Time
	keys     *statemac.Keyring
	app      string
	folderOK func(ctx context.Context) error
}

// Open prepares an installer. Root is created at mode 0700.
func Open(cfg Config) (*Installer, error) {
	if strings.TrimSpace(cfg.Root) == "" {
		return nil, errors.New("installer: root is empty")
	}
	if cfg.Approver == nil {
		return nil, errors.New("installer: nil approver")
	}
	if cfg.Rules == nil {
		return nil, errors.New("installer: nil rules")
	}
	if cfg.Logs == nil {
		return nil, errors.New("installer: nil audit log")
	}
	if err := checkArch(cfg.Arch); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(cfg.Root)
	if err != nil {
		return nil, fmt.Errorf("installer: root: %w", err)
	}
	if err := mkdir0700(abs); err != nil {
		return nil, err
	}
	if err := mkdir0700(filepath.Join(abs, "plugins")); err != nil {
		return nil, err
	}
	ins := &Installer{
		root:     abs,
		approver: cfg.Approver,
		rules:    cfg.Rules,
		logs:     cfg.Logs,
		arch:     cfg.Arch,
		releases: cfg.Releases,
		quiet:    cfg.QuietUpdates,
		clock:    cfg.Clock,
		keys:     cfg.Keys,
		app:      strings.TrimSpace(cfg.AppVersion),
		folderOK: cfg.FolderAllowed,
	}
	if ins.clock == nil {
		ins.clock = time.Now
	}
	if cfg.Sources != nil {
		cp := *cfg.Sources
		ins.sources = &cp
	}
	return ins, nil
}

// releaseBuild reports whether the app is a released version, not a
// development build.
func (ins *Installer) releaseBuild() bool {
	return ins.app != "" && ins.app != "dev"
}

// checkFolder makes sure a development folder may be read. update is true
// when the folder is the one recorded for an installed plugin.
func (ins *Installer) checkFolder(ctx context.Context, update bool) error {
	if ins.folderOK == nil {
		if update && ins.releaseBuild() {
			return fmt.Errorf("installer: %w", ErrFolderOff)
		}
		return nil
	}
	if err := ins.folderOK(ctx); err != nil {
		return fmt.Errorf("installer: %w: %w", ErrFolderOff, err)
	}
	return nil
}

// Official reports whether rec is a catalog plugin from the official
// repository. A plugin installed from a development folder is official
// only in a development build: its manifest can name any id and any
// repository, so in a release build the id and repository alone prove
// nothing.
func (ins *Installer) Official(rec Record) bool {
	want, ok := reservedRepo(rec.ID)
	if !ok || !strings.EqualFold(rec.Repository, want) {
		return false
	}
	return !rec.Developer || ins == nil || !ins.releaseBuild()
}

func (ins *Installer) ready() error {
	if ins == nil {
		return errors.New("installer: nil installer")
	}
	return nil
}

func ctxErr(ctx context.Context) error {
	if ctx == nil {
		return errors.New("installer: nil context")
	}
	return ctx.Err()
}

func checkArch(arch string) error {
	switch arch {
	case "amd64", "arm64":
		return nil
	default:
		return fmt.Errorf("installer: arch %q is invalid", arch)
	}
}

func checkVault(name string) error {
	if name == "" || len(name) > 255 || !vaultNameRE.MatchString(name) {
		return fmt.Errorf("installer: vault name %q is invalid", name)
	}
	return nil
}

func checkID(name string) error {
	if !pluginIDRE.MatchString(name) {
		return fmt.Errorf("installer: plugin id %q is invalid", name)
	}
	return nil
}

func checkVersion(version string) error {
	if version == "" || version == "." || version == ".." || strings.ContainsAny(version, `/\`) {
		return fmt.Errorf("installer: version %q is invalid", version)
	}
	return nil
}

func (ins *Installer) now() (time.Time, error) {
	t := ins.clock()
	if t.IsZero() {
		return time.Time{}, errors.New("installer: clock returned the zero time")
	}
	return t.UTC(), nil
}

func (ins *Installer) approve(ctx context.Context, vault, reason string) error {
	req := biometric.Request{Vault: vault, Reason: reason}
	if err := req.Validate(); err != nil {
		return fmt.Errorf("installer: approval: %w", err)
	}
	res, err := ins.approver.Approve(ctx, req)
	if err != nil {
		return fmt.Errorf("installer: approval: %w", err)
	}
	if res != biometric.Approved {
		return fmt.Errorf("installer: approval: %s: %w", res, ErrNotApproved)
	}
	return nil
}

func (ins *Installer) audit(vault string, e audit.Entry) error {
	lg, err := ins.logs(vault)
	if err != nil {
		return fmt.Errorf("installer: audit: %w", err)
	}
	if lg == nil {
		return errors.New("installer: audit: nil log")
	}
	if e.Vault == "" {
		e.Vault = vault
	}
	if _, err := lg.Append(e); err != nil {
		return fmt.Errorf("installer: audit: %w", err)
	}
	return nil
}

func copyVars(in map[string][]string) map[string][]string {
	out := make(map[string][]string, len(in))
	for k, v := range in {
		// Keep an empty list empty, not nil: nil is saved as null, and a
		// plugin cannot start with a null variable.
		out[k] = append([]string{}, v...)
	}
	return out
}

func equalVars(a, b map[string][]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, av := range a {
		bv, ok := b[k]
		if !ok || len(av) != len(bv) {
			return false
		}
		for i := range av {
			if av[i] != bv[i] {
				return false
			}
		}
	}
	return true
}

func nonNil(ss []string) []string {
	if ss == nil {
		return []string{}
	}
	return ss
}

func dynamicOf(m *manifest.Manifest) bool {
	return m != nil && m.NetworkRules != nil && m.NetworkRules.Dynamic
}

func mkdir0700(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("installer: mkdir %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("installer: chmod %s: %w", dir, err)
	}
	return nil
}

// lockOptions builds resolver options. include nil locks no optional tools.
func (ins *Installer) lockOptions(include map[string]bool) resolver.Options {
	return resolver.Options{IncludeOptional: include, Sources: ins.sources}
}
