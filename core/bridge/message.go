package bridge

import (
	"encoding/json"

	"github.com/dlebee/credential-vault/core/engine"
)

// Request is one UI-to-app command.
type Request struct {
	ID   string          `json:"id"`
	Cmd  string          `json:"cmd"`
	Args json.RawMessage `json:"args"`
}

// Reply is one app-to-UI answer to a command.
type Reply struct {
	ID     string `json:"id"`
	OK     bool   `json:"ok"`
	Error  string `json:"error,omitempty"`
	Result any    `json:"result,omitempty"`
}

// Event is one pushed app-to-UI notification.
type Event struct {
	Event string `json:"event"`
	Data  any    `json:"data"`
}

type vaultListResult struct {
	Vaults []vaultView `json:"vaults"`
	// Setup is true once the first vault and its recovery code exist. The UI
	// shows the welcome flow while it is false.
	Setup bool `json:"setup"`
	// Uses says which vault az, gh, wrangler, git and ssh use now.
	Uses []engine.ToolUse `json:"uses,omitempty"`
}

type vaultView struct {
	Name      string `json:"name"`
	Label     string `json:"label,omitempty"`
	Created   string `json:"created"`
	MemoryMB  int    `json:"memoryMB"`
	CPUs      int    `json:"cpus"`
	UnlockFor string `json:"unlockFor"`
	State     string `json:"state"`
	OpenUntil string `json:"openUntil,omitempty"`
	// Shells is true when interactive shells are allowed in the vault.
	Shells bool `json:"shells"`
	// PortWarnings are the engine's sentences about local ports of the
	// vault that another program holds.
	PortWarnings []string `json:"portWarnings,omitempty"`
}

type orderArgs struct {
	Vaults []string `json:"vaults"`
}

type createArgs struct {
	Name      string `json:"name"`
	Label     string `json:"label"`
	MemoryMB  int    `json:"memoryMB"`
	CPUs      int    `json:"cpus"`
	UnlockFor string `json:"unlockFor"`
}

type createResult struct {
	Name  string `json:"name"`
	Shown bool   `json:"shown"`
}

// vaultArgs name a vault. The words of an approval prompt are never an
// argument: the bridge writes them from the arguments it has checked.
type vaultArgs struct {
	Vault    string `json:"vault"`
	Duration string `json:"duration"`
}

// noArgs is for a command that takes none.
type noArgs struct{}

type pluginVaultArgs struct {
	Vault string `json:"vault"`
}

type planArgs struct {
	Vault     string              `json:"vault"`
	Owner     string              `json:"owner"`
	Repo      string              `json:"repo"`
	Path      string              `json:"path"`
	Tag       string              `json:"tag"`
	Folder    string              `json:"folder"`
	Variables map[string][]string `json:"variables"`
}

type planResult struct {
	PlanID      string `json:"planId"`
	Vault       string `json:"vault"`
	Developer   bool   `json:"developer"`
	ID          string `json:"id"`
	Name        string `json:"name"`
	Version     string `json:"version"`
	Author      string `json:"author"`
	Repository  string `json:"repository"`
	Path        string `json:"path,omitempty"`
	Tag         string `json:"tag"`
	Description string `json:"description,omitempty"`
	License     string `json:"license,omitempty"`
	Tools       any    `json:"tools"`
	Optional    any    `json:"optional"`
	Daemons     any    `json:"daemons"`
	Hosts       any    `json:"hosts"`
	Dynamic     bool   `json:"dynamic"`
	Variables   any    `json:"variables"`
	Exports     any    `json:"exports"`
	Replaces    string `json:"replaces,omitempty"`
}

type installArgs struct {
	PlanID    string              `json:"planId"`
	Optional  map[string]bool     `json:"optional"`
	Variables map[string][]string `json:"variables"`
}

type removeArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
}

// updateArgs is plugin.update's. PlanID is empty on the first call and,
// when that call answered with new hosts or tools, the planId it gave on
// the call that applies the update.
type updateArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
	PlanID string `json:"planId"`
}

// updateAllArgs is plugin.updateAll's. PlanID is empty on the first call,
// which only reads, and then the planId of the list it answered with.
type updateAllArgs struct {
	Vault  string `json:"vault"`
	PlanID string `json:"planId"`
}

// updateAllResult is plugin.updateAll's answer. The first call changes
// nothing: Updates is what would be updated and what each adds, and PlanID
// names that list. The second call answers with those that were updated.
// Failed is every plugin that could not be.
type updateAllResult struct {
	PlanID  string         `json:"planId"`
	Updates []pluginUpdate `json:"updates"`
	Failed  []updateFailed `json:"failed"`
}

type pluginUpdate struct {
	Plugin string `json:"plugin"`
	Name   string `json:"name"`
	From   string `json:"from"`
	updateResult
}

type updateFailed struct {
	Plugin string `json:"plugin"`
	Name   string `json:"name"`
	Error  string `json:"error"`
}

type viewArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
}

// checkUpdateArgs is plugin.checkUpdate's. Now reads the releases again
// even when the last answer is recent.
type checkUpdateArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
	Now    bool   `json:"now"`
}

type eventArgs struct {
	Vault  string          `json:"vault"`
	Plugin string          `json:"plugin"`
	Event  json.RawMessage `json:"event"`
}

type hostArgs struct {
	Vault string `json:"vault"`
	Host  string `json:"host"`
}

type activityArgs struct {
	Vault string `json:"vault"`
	Since string `json:"since"`
}

type auditArgs struct {
	Vault  string `json:"vault"`
	Plugin string `json:"plugin"`
	Kind   string `json:"kind"`
	Since  string `json:"since"`
	Until  string `json:"until"`
	Limit  int    `json:"limit"`
}

type settingsPutArgs struct {
	General *GeneralSettings `json:"general"`
	Buddy   *BuddySettings   `json:"buddy"`
	Catalog *CatalogSettings `json:"catalog"`
}

type configureArgs struct {
	Vault     string  `json:"vault"`
	UnlockFor *string `json:"unlockFor"`
	MemoryMB  *int    `json:"memoryMB"`
	CPUs      *int    `json:"cpus"`
	Label     *string `json:"label"`
}

// updateResult is plugin.update's answer. When the update asks for
// something new, the first call changes nothing: Updated is false and PlanID names
// the release that was read, for the page to show what is new and send
// back. Version is the release the answer is about.
type updateResult struct {
	Updated  bool     `json:"updated"`
	NewHosts []string `json:"newHosts"`
	NewTools []string `json:"newTools"`
	// NewDaemons are programs it adds in the vault, NewExports files it
	// adds under this plugin's exports, NewChannels ("daemon/channel") the
	// local ports and sockets it adds, those of a new program included.
	NewDaemons  []string `json:"newDaemons"`
	NewExports  []string `json:"newExports"`
	NewChannels []string `json:"newChannels"`
	// NewToolSources says where each of NewTools comes from.
	NewToolSources []updateSource `json:"newToolSources"`
	// OpenedChannels are local ports and sockets that were there and get
	// easier to reach: a socket that becomes a TCP port, or a TCP port
	// that stops using TLS. Like NewChannels, each says what it now is.
	OpenedChannels []string `json:"openedChannels"`
	// NewRuntimes are shared runtimes it adds in the vault.
	NewRuntimes []string `json:"newRuntimes"`
	// NewAccepts are calls it lets other plugins answer for it, and
	// NewProvides calls it answers for other plugins.
	NewAccepts  []string `json:"newAccepts"`
	NewProvides []string `json:"newProvides"`
	// NewSources are installed tools it takes from another source.
	NewSources []updateSource `json:"newSources"`
	// Dynamic: it may now ask to reach more hosts later.
	Dynamic bool   `json:"dynamic"`
	PlanID  string `json:"planId,omitempty"`
	Version string `json:"version,omitempty"`
}

// updateSource is a tool and where an update takes it from. URL is set
// when the plugin's author pinned a file.
type updateSource struct {
	Name   string `json:"name"`
	Source string `json:"source"`
	URL    string `json:"url,omitempty"`
}

type mcpApp struct {
	Name     string `json:"name"`
	Created  string `json:"created"`
	LastUsed string `json:"lastUsed"`
	// Client is what the app called itself when it last connected.
	Client string `json:"client,omitempty"`
	// Command adds this pairing to Claude Code by hand. It names the
	// code file, never the code.
	Command string `json:"command,omitempty"`
	// ClaudeCode: Claude Code's credential-vault server uses this pairing.
	ClaudeCode bool `json:"claudeCode"`
	// Desktop marks the Claude Desktop pairing, used by its extension.
	Desktop bool `json:"desktop,omitempty"`
}

type mcpStateResult struct {
	// ClaudeDesktop: Claude Desktop has this app's extension installed.
	ClaudeDesktop bool `json:"claudeDesktop"`
	// CanInstallDesktop: the app can install the Claude Desktop extension.
	CanInstallDesktop bool     `json:"canInstallDesktop"`
	Enabled           bool     `json:"enabled"`
	ShowVaultNames    bool     `json:"showVaultNames"`
	Apps              []mcpApp `json:"apps"`
}

type mcpEnabledArgs struct {
	Enabled bool `json:"enabled"`
}

type mcpShowArgs struct {
	Show bool `json:"show"`
}

type mcpPairArgs struct {
	Name string `json:"name"`
}
