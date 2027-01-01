package bridge

import (
	"context"
	"encoding/json"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/egress"
	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// Core is the UI-facing engine API the bridge calls.
// [*engine.Engine] implements it.
type Core interface {
	ListVaults() ([]engine.Vault, error)
	SetVaultOrder(ctx context.Context, names []string) error
	ToolUses() []engine.ToolUse
	// SetupDone reports whether Setup saved the recovery code.
	SetupDone() (bool, error)
	Setup(ctx context.Context) error
	// SetupOptions lists the unlock methods first-run setup can offer;
	// SetupRecovery shows and checks the recovery code; SetupFinish enrols
	// the chosen method and writes the installation.
	SetupOptions(ctx context.Context) engine.SetupOptions
	SetupRecovery(ctx context.Context) error
	SetupFinish(ctx context.Context, method string) error
	CreateVault(ctx context.Context, name string, opt vaults.Options) (engine.Created, error)
	Unlock(ctx context.Context, vault, reason string, d time.Duration) error
	KeepOpen(ctx context.Context, vault string, d time.Duration) error
	Lock(vault string) error
	Destroy(ctx context.Context, vault, reason string) error
	DestroyAll(ctx context.Context, reason string) error
	Recover(ctx context.Context, method string) (int, error)
	NewRecoveryCode(ctx context.Context, reason string) error
	// UnlockSettings reports the global unlock rule; AdoptUnlockRule moves
	// an installation from the earlier Touch ID format to it.
	UnlockSettings(ctx context.Context) (engine.UnlockSettings, error)
	AdoptUnlockRule(ctx context.Context) error
	// AddUnlockMethod registers a method of kind and adds it to the rule;
	// RemoveUnlockMethod unregisters one and drops its sealed share in one
	// write. Every kind goes through the same two.
	AddUnlockMethod(ctx context.Context, kind, label string) error
	// CancelUnlockFlow cancels the add-method or setup flow in progress.
	CancelUnlockFlow()
	// AddSecurityKey adds one more security key (its own flow, not setup).
	AddSecurityKey(ctx context.Context, label string) error
	// ContinueUnlockFlow is the screen's go-ahead after its countdown.
	ContinueUnlockFlow()
	// SetupCommit writes what the wizard built; SetupAbort throws it away.
	SetupCommit(ctx context.Context) error
	SetupAbort()
	// RemoveUnlockMethod unregisters a method and takes it out of the rule;
	// RenameUnlockMethod changes a security key's name.
	RemoveUnlockMethod(ctx context.Context, id string) error
	RenameUnlockMethod(ctx context.Context, id, name string) error
	// SetPreferredKey makes a security key the one asked first.
	SetPreferredKey(ctx context.Context, id string) error
	// SetPrimaryMethod makes a method of the rule the one asked by default
	// ("" for the rule's order).
	SetPrimaryMethod(ctx context.Context, id string) error
	Configure(ctx context.Context, vault string, opt vaults.ConfigureOpts) error
	SetUnlockLimits(maxUnlock, reminderLead time.Duration) error
	Approve(ctx context.Context, vault, reason string) error
	SetShells(ctx context.Context, vault string, allow bool) error
	OpenShell(ctx context.Context, vault string, cols, rows int, sink engine.ShellSink) (*engine.Shell, error)

	Installed(vault string) ([]installer.Record, error)
	Plan(ctx context.Context, src installer.Source, vault string, vars map[string][]string) (installer.InstallPlan, error)
	Install(ctx context.Context, plan installer.InstallPlan, choices installer.Choices, reason string) error
	// NewestVersion is the newest released version of an installed plugin,
	// "" when it came from a folder.
	// UpdateAll applies several updates of one vault with one approval. It
	// answers with an error, or nil, for each plan.
	UpdateAll(ctx context.Context, plans []installer.InstallPlan) ([]error, error)
	NewestVersion(ctx context.Context, vault, id string) (string, error)
	Update(ctx context.Context, vault, id string) (installer.Update, error)
	Remove(ctx context.Context, vault, id, reason string) error
	PluginView(ctx context.Context, vault, plugin string) (json.RawMessage, error)
	PluginEvent(ctx context.Context, vault, plugin string, ev protocol.UIParams) (json.RawMessage, error)

	Rules(vault string) ([]rules.Rule, error)
	Block(vault, host string) error
	Unblock(ctx context.Context, vault, host string) error
	AddRule(ctx context.Context, vault string, req rules.AddRequest) (rules.Rule, error)
	RemoveRule(vault, host string) error

	Activity(vault string, since time.Time) (egress.Snapshot, error)
	Processes(ctx context.Context, vault string) (engine.ProcessList, error)
	Audit(vault string, filter audit.Filter) ([]audit.Entry, error)
	// LogDamage says why vault's activity log takes no entries, or "".
	LogDamage(vault string) string
	// RestartLog sets a damaged activity log aside and starts a new one,
	// after an approval the engine words. It returns where the old files
	// are.
	RestartLog(ctx context.Context, vault string) (string, error)

	Events() <-chan engine.Event
}
