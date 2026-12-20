package manifest

import "strings"

// FormatVersion is the only manifest format this package accepts.
const FormatVersion = 1

// ProtocolV1 is the JSON-RPC protocol named by a manifest.
const ProtocolV1 = "cv.plugin.v1"

// Channel kinds named by daemons.<name>.channels.<name>.type.
const (
	// ChannelTCP is a TCP port on 127.0.0.1.
	ChannelTCP = "tcp"
	// ChannelUnix is a Unix socket under the app's directory.
	ChannelUnix = "unix"
)

// Variable types named by variables.<name>.type.
const (
	// VarHost is a host name or a *.domain wildcard.
	VarHost = "host"
	// VarText is an arbitrary single-line string.
	VarText = "text"
	// VarNumber is a decimal number.
	VarNumber = "number"
)

// Manifest is a parsed cvplugin.yaml file.
type Manifest struct {
	// Manifest is the format version. It must be 1.
	Manifest int `yaml:"manifest"`
	// ID is the plugin's name inside a vault. It matches [a-z0-9-] and does
	// not start or end with a dash.
	ID string `yaml:"id"`
	// Name is the label shown on the plugin's tab and prompts.
	Name string `yaml:"name"`
	// Version is the release version without a leading v. The release tag is
	// v<version>, or <path>/v<version> when Path is set.
	Version string `yaml:"version"`
	// Protocol is the protocol the plugin speaks. It must be cv.plugin.v1.
	Protocol string `yaml:"protocol"`
	// Author is the display name of who made the plugin.
	Author string `yaml:"author"`
	// Repository is where the plugin lives, as github.com/owner/repo.
	Repository string `yaml:"repository"`
	// Path is the plugin's folder when several plugins share a repository.
	// Empty means the repository holds this plugin alone.
	Path string `yaml:"path,omitempty"`
	// Description is one catalog line. Empty means the manifest omitted it.
	Description string `yaml:"description,omitempty"`
	// License is one SPDX identifier, such as Apache-2.0. Empty means omitted.
	License string `yaml:"license,omitempty"`
	// MinApp is the oldest Credential Vault release this plugin works with,
	// as a semver without a leading v, such as 0.9.0. Empty means any app.
	// An app older than MinApp refuses to install or update to this release.
	MinApp string `yaml:"minApp,omitempty"`
	// Tools are the programs to install in the vault, keyed by tool name.
	// A short-form entry is a version range string and is stored in Version.
	Tools map[string]Tool `yaml:"tools,omitempty"`
	// Runtimes are shared Azure Linux layers the tools need, such as
	// certs, libc, python, shell, and git. Empty means the plugin asked
	// for none. The engine installs missing layers before the tools.
	Runtimes []string `yaml:"runtimes,omitempty"`
	// Daemons are the programs the supervisor runs in the vault, keyed by name.
	// Each daemon's release file is <name>-linux-amd64 or <name>-linux-arm64.
	Daemons map[string]Daemon `yaml:"daemons,omitempty"`
	// Exports are relative file names written for other programs on the Mac.
	// Names may contain {{vault}}, {{plugin}}, and {{variable}} placeholders.
	Exports []string `yaml:"exports,omitempty"`
	// NetworkRules are the vault's outbound hosts. Nil means the manifest
	// omitted the field.
	NetworkRules *NetworkRules `yaml:"networkRules,omitempty"`
	// Variables are values the user sets. Rules and export names can refer to
	// them with {{name}}.
	Variables map[string]Variable `yaml:"variables,omitempty"`
	// Integrations are calls between plugins in one vault. Nil means the
	// manifest omitted the field.
	Integrations *Integrations `yaml:"integrations,omitempty"`
	// Assets maps a release file name to its digest, sha256:<64 hex digits>.
	// plugin.wasm is required. The agreed sample manifests use the placeholder
	// digest sha256:… (U+2026) and that exact value is accepted.
	Assets map[string]string `yaml:"assets"`
}

// Tool is one entry under tools. A short-form range is stored in Version
// with the other fields left at zero.
type Tool struct {
	// Version is a version range, or an exact version when URL is set.
	Version string `yaml:"version"`
	// From is an upstream source such as github:owner/repo, rpm:…, or pypi:….
	From string `yaml:"from,omitempty"`
	// URL is the https URL of an exact pin.
	URL string `yaml:"url,omitempty"`
	// SHA256 is the hex digest of a pin. It is 64 hex digits, without a
	// sha256: prefix, and is set only together with URL.
	SHA256 string `yaml:"sha256,omitempty"`
	// Optional means the user adds the tool from the plugin tab.
	Optional bool `yaml:"optional,omitempty"`
	// Description is one line shown for an optional tool.
	Description string `yaml:"description,omitempty"`
	// Suggest is another plugin id. When that plugin is installed, the tab
	// offers this tool first. It never installs the tool by itself.
	Suggest string `yaml:"suggest,omitempty"`
	// Asset is the GitHub release asset name pattern. Empty uses the
	// resolver default. Placeholders: {tool}, {name}, {version}, {tag},
	// {arch}, {os}.
	Asset string `yaml:"asset,omitempty"`
	// Checksum is the GitHub checksums asset name pattern. Empty uses
	// SHA256SUMS. A release with no checksum file is allowed only as a
	// pin (url and sha256).
	Checksum string `yaml:"checksum,omitempty"`
	// Kind is how the vault unpacks the file: binary, tar.gz, zip, rpm,
	// or wheel. Empty means the resolver infers it from the source.
	Kind string `yaml:"kind,omitempty"`
	// Member is the path of the executable inside a tar.gz, zip, or rpm.
	Member string `yaml:"member,omitempty"`
	// TagPrefix is stripped from GitHub tags before version matching,
	// for tags such as azure-cli-2.94.1.
	TagPrefix string `yaml:"tagPrefix,omitempty"`
	// Entry is the Python module for a wheel, such as linodecli.
	Entry string `yaml:"entry,omitempty"`
	// Check is argv run inside the vault after install. argv[0] is the
	// tool's own name. At most 16 args of at most 256 bytes. No shell.
	Check []string `yaml:"check,omitempty"`
	// Launcher starts a tool that is not a standalone binary, such as az.
	Launcher *Launcher `yaml:"launcher,omitempty"`
	// Env is set every time the tool runs, whichever plugin runs it.
	// $DATA is this plugin's data folder in the vault, which is deleted
	// when the plugin is removed. A tool keeps its sign-in there (for
	// example AZURE_CONFIG_DIR=$DATA/cli/azure), so another plugin that
	// runs the tool, such as Kubernetes running az, uses the same sign-in.
	// Each line is KEY=VALUE; KEY matches [A-Z_][A-Z0-9_]*. At most 16.
	Env []string `yaml:"env,omitempty"`
}

// Launcher is a cvexec script: env lines and the command to run.
type Launcher struct {
	Env  []string `yaml:"env,omitempty" json:"env,omitempty"`
	Exec []string `yaml:"exec" json:"exec"`
}

// Daemon is one program the supervisor runs in the vault.
type Daemon struct {
	// Channels are named pipes from the Mac into this daemon.
	Channels map[string]Channel `yaml:"channels,omitempty"`
}

// Channel is one local port or socket on the Mac, piped to a daemon.
type Channel struct {
	// Type is tcp or unix.
	Type string `yaml:"type"`
	// TLS wraps a tcp channel with the app's certificate. It is refused on
	// unix channels. False is the default.
	TLS bool `yaml:"tls,omitempty"`
	// HTTP says the channel carries plain HTTP/1.1. While the vault is
	// locked or stopped, the Mac side then answers 503 with a short
	// message naming the vault, instead of closing the connection with no
	// bytes, so a client such as gh prints why. False is the default.
	HTTP bool `yaml:"http,omitempty"`
	// HTTP2 offers HTTP/2 on a tls channel (ALPN h2, then http/1.1), and
	// the daemon must accept HTTP/2 without TLS (prior knowledge). A client
	// such as kubectl then sends all its requests to one cluster over one
	// connection instead of one connection per watch. False is the default.
	HTTP2 bool `yaml:"http2,omitempty"`
}

// NetworkRules is where the vault may connect.
type NetworkRules struct {
	// Static is the host:port list approved at install. An entry may contain
	// placeholders. A list variable expands to one rule per value.
	Static []string `yaml:"static,omitempty"`
	// Dynamic is true when the plugin may ask for more hosts later, each with
	// Touch ID. False is the default.
	Dynamic bool `yaml:"dynamic,omitempty"`
}

// Variable is one user-set value named in rules and export paths.
type Variable struct {
	// Description is the one-line label on the settings form.
	Description string `yaml:"description"`
	// Type is host, text, or number.
	Type string `yaml:"type"`
	// List means the variable holds several values. Each value becomes its
	// own rule or export name.
	List bool `yaml:"list,omitempty"`
	// Choices are the values the form offers.
	Choices []string `yaml:"choices,omitempty"`
	// Custom means the user may type a value that is not in Choices.
	Custom bool `yaml:"custom,omitempty"`
	// Pattern is a Go regular expression applied to text and number values.
	// It is unanchored unless the pattern itself anchors with ^ and $.
	// Host variables cannot set a pattern.
	Pattern string `yaml:"pattern,omitempty"`
}

// Integrations are calls between plugins in the same vault, made daemon to
// daemon through the supervisor. A call's full name is
// <namespace>/<version>/<call>, for example cv/kubernetes/v1/cluster-list.
type Integrations struct {
	// Accepts are the calls other plugins may answer for this plugin, as
	// v<N>/<call>. They live under this plugin's own namespace
	// ([Manifest.Namespace]), which is never written here.
	Accepts []string `yaml:"accepts,omitempty"`
	// Provides are the calls this plugin answers for others, keyed by the
	// plugin id they plug into.
	Provides map[string]Provided `yaml:"provides,omitempty"`
}

// Provided is what a plugin answers for one other plugin.
type Provided struct {
	// Name is that plugin's namespace, such as cv/kubernetes.
	Name string `yaml:"name"`
	// Calls are v<N>/<call> entries the other plugin accepts.
	Calls []string `yaml:"calls"`
}

// OfficialRepository is where the official plugins are published. Their
// namespace publisher is "cv".
const OfficialRepository = "github.com/dlebee/credential-vault"

// Namespace is the plugin's integration namespace: cv/<id> for an official
// plugin, otherwise <repository owner>/<id>.
func (m *Manifest) Namespace() string {
	if m == nil {
		return ""
	}
	if strings.EqualFold(m.Repository, OfficialRepository) {
		return "cv/" + m.ID
	}
	parts := strings.Split(m.Repository, "/")
	if len(parts) == 3 {
		return strings.ToLower(parts[1]) + "/" + m.ID
	}
	return ""
}

// FullCall joins a namespace and a v<N>/<call> entry.
func FullCall(namespace, call string) string { return namespace + "/" + call }
