package mcp

import (
	"context"
	"errors"
	"time"

	"github.com/dlebee/credential-vault/core/ports/biometric"
)

// Errors an Engine may return from Unlock and Lock. The server maps them
// onto the unlock_vault result strings the old client already understands.
var (
	// ErrNoVault means the named vault does not exist.
	ErrNoVault = errors.New("mcp: no such vault")
	// ErrDenied means the person dismissed Touch ID.
	ErrDenied = errors.New("mcp: unlock denied")
	// ErrTimeout means Touch ID timed out.
	ErrTimeout = errors.New("mcp: unlock timed out")
	// ErrCancelled means the prompt was withdrawn.
	ErrCancelled = errors.New("mcp: unlock cancelled")
	// ErrAlreadyOpen means the vault was already unlocked.
	ErrAlreadyOpen = errors.New("mcp: vault already open")
	// ErrLocked means the vault is locked, so there is no window to extend.
	ErrLocked = errors.New("mcp: vault is locked")
	// ErrRuleBlocked means the user blocked the host an app asked for.
	ErrRuleBlocked = errors.New("mcp: host is blocked")
	// ErrNoRule means the app asked for no rule for the host that still exists.
	ErrNoRule = errors.New("mcp: no such rule")
	// ErrBusy means another unlock of the vault is under way, or the
	// person took the unlock over; the app may ask again later.
	ErrBusy = errors.New("mcp: another unlock is under way")
)

// Engine is what the MCP tools need from the vault engine.
// core/engine is expected to satisfy this interface. Implementations
// must never return credentials, tokens or command output.
type Engine interface {
	// ListVaults returns every vault with its state and what it reaches.
	ListVaults(ctx context.Context) ([]VaultInfo, error)
	// DescribeVault returns one vault. An unknown name is ErrNoVault.
	DescribeVault(ctx context.Context, name string) (VaultInfo, error)
	// Unlock asks Touch ID with reason and opens the vault for window.
	// app is the paired name from the pairing record the connection
	// authenticated with. reason is the exact dialog text, already
	// naming that app and quoting its reason. A zero window means the
	// vault's own.
	Unlock(ctx context.Context, vault, app, reason string, window time.Duration) (UnlockResult, error)
	// Extend asks for approval with reason and keeps an open vault open
	// for window from then on. It never shortens the time left. A vault
	// that is locked, or locks before the answer, is ErrLocked.
	Extend(ctx context.Context, vault, app, reason string, window time.Duration) (UnlockResult, error)
	// Lock locks the vault. No Touch ID.
	Lock(ctx context.Context, vault string) error
	// AddRule asks the user to let an open vault reach req.Host for a
	// limited time. It returns the rule's end, or zero when the host was
	// already allowed without one.
	AddRule(ctx context.Context, vault string, req RuleRequest) (RuleResult, error)
	// RemoveRule removes a rule app asked for and closes its connections.
	// Any other rule is ErrNoRule. No approval.
	RemoveRule(ctx context.Context, vault, host, app string) error
	// Activity returns a filtered summary for the vault, newest first.
	// limit is 1 to 50. Implementations pass what they read from the audit
	// log through FilterActivity and return nothing else.
	Activity(ctx context.Context, vault string, limit int) ([]ActivityEntry, error)
	// Audit records one entry in vault's audit log, or in the
	// installation's log when vault is "". The server calls it for
	// connections, tool calls, refusals and pauses. A failure to record is
	// the implementation's to handle: it must not fail the call.
	Audit(vault, kind string, fields map[string]string)
	// Approver is Touch ID for pairing and for turning MCP back on.
	Approver() biometric.Approver
}

// RuleRequest is a temporary network rule a paired app asks for. App is the
// paired name; Reason is the app's own words, cleaned.
type RuleRequest struct {
	Host   string
	For    time.Duration
	App    string
	Reason string
}

// RuleResult is the rule that allows the host now.
type RuleResult struct {
	Host  string
	Until time.Time
}

// VaultInfo is one vault as a paired app may see it. Names only.
type VaultInfo struct {
	// Name is the vault name. Empty when names are hidden from paired apps.
	Name string `json:"name,omitempty"`
	// State is "open" or "locked".
	State string `json:"state"`
	// OpenUntil is the end of the current window. Zero when locked.
	OpenUntil time.Time `json:"openUntil,omitzero"`
	// MinutesLeft is whole minutes remaining, rounded up. Zero when locked.
	MinutesLeft int `json:"minutesLeft,omitempty"`
	// Window is the vault's own unlock window.
	Window time.Duration `json:"-"`
	// WindowMinutes is Window in minutes, for the JSON the tools return.
	WindowMinutes int `json:"windowMinutes,omitempty"`
	// MemoryMB is the guest memory.
	MemoryMB int `json:"memoryMB,omitempty"`
	// CPUs is the guest CPU count.
	CPUs int `json:"cpus,omitempty"`
	// Plugins are the installed plugin ids.
	Plugins []string `json:"plugins,omitempty"`
	// NetworkRules is how many network rules the vault has.
	NetworkRules int `json:"networkRules,omitempty"`
	// Accounts are the account names the vault was last seen signed in as.
	Accounts []Account `json:"accounts,omitempty"`
	// KubeContexts are Kubernetes context names.
	KubeContexts []string `json:"kubeContexts,omitempty"`
	// GitHosts are git host names.
	GitHosts []string `json:"gitHosts,omitempty"`
	// CanUnlock is whether this pairing may ask to unlock.
	CanUnlock bool `json:"canUnlock"`
	// CanLock is whether this pairing may lock.
	CanLock bool `json:"canLock"`
	// Rules is filled by describe_vault.
	Rules []RuleInfo `json:"rules,omitempty"`
}

// Account is one signed-in identity. Names only, never a token.
type Account struct {
	Plugin      string    `json:"plugin"`
	Account     string    `json:"account,omitempty"`
	Detail      []string  `json:"detail,omitempty"`
	LastSeen    time.Time `json:"lastSeen,omitzero"`
	LastSeenAgo string    `json:"lastSeenAgo,omitempty"`
}

// RuleInfo is one network rule as describe_vault returns it.
type RuleInfo struct {
	Host   string `json:"host"`
	Reason string `json:"reason,omitempty"`
	From   string `json:"from,omitempty"`
	// Until is when a temporary rule ends.
	Until time.Time `json:"until,omitzero"`
}

// UnlockResult is how an unlock finished.
type UnlockResult struct {
	// Result is unlocked, extended, already-open, denied, timeout or cancelled.
	Result string
	// Until is the window end when Result is unlocked, extended or already-open.
	Until time.Time
}

// ActivityEntry is one allow-listed audit line. FilterActivity makes them.
type ActivityEntry struct {
	Time  time.Time `json:"time"`
	Event string    `json:"event"`
	// Plugin is the plugin id the entry is about, for the kinds that have one.
	Plugin string            `json:"plugin,omitempty"`
	Detail map[string]string `json:"detail,omitempty"`
}

// UnlockMethodLister is the optional part of an Engine that lists the
// installation's unlock methods, so a paired app can name one with
// unlock_vault's method. Method ids and kinds only; nothing secret.
type UnlockMethodLister interface {
	UnlockMethods(ctx context.Context) (UnlockMethods, error)
}

// UnlockMethods is what whoami shows of the unlock settings.
type UnlockMethods struct {
	// Primary is the method asked by default; "" means the rule's order.
	Primary string `json:"primary"`
	// Methods are the ones in the unlock rule, which unlock_vault may name.
	Methods []UnlockMethodInfo `json:"methods"`
}

// UnlockMethodInfo is one method of the unlock rule.
type UnlockMethodInfo struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
}
