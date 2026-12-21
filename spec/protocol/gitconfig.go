package protocol

// MethodGitConfig is sent by the official Git plugin to have the app write
// its per-vault git config. The plugin hands over data, never config text:
// the app checks every value, renders the file itself and rebuilds the
// shared include. The raw export method is refused for Git.
const MethodGitConfig = "gitConfig"

// GitConfigParams is the params object of gitConfig. The vault, the git
// channel address and the helper path are the app's own: the plugin does
// not send them.
type GitConfigParams struct {
	// Local is the git channel token written as X-CV-Token: [A-Za-z0-9_-].
	Local string `json:"local"`
	// Hosts are the host rows that go through the vault.
	Hosts []GitConfigHost `json:"hosts"`
	// Signing is the key chosen to sign commits, if any.
	Signing GitConfigSigning `json:"signing"`
}

// GitConfigHost is one host row: exact names or *.domain patterns, plus
// extra https://[user@]host/ prefixes that a provider listed.
type GitConfigHost struct {
	Patterns []string       `json:"patterns"`
	URLs     []GitConfigURL `json:"urls,omitempty"`
}

// GitConfigURL is one remote URL prefix and the host it reaches.
type GitConfigURL struct {
	Prefix string `json:"prefix"`
	Host   string `json:"host"`
}

// GitConfigSigning is the authorized_keys line of the signing key and
// whether commits are signed with it.
type GitConfigSigning struct {
	Public string `json:"public"`
	Sign   bool   `json:"sign"`
}
