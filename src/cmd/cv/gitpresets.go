package main

// Git hosts are picked, not typed (decided 2026-12-18). The Git plugin
// starts with no hosts; its tab offers presets and a custom pattern. Each
// entry says which hosts get the vault's token: the vault adds a token only
// to requests whose host matches that entry's patterns (src/core/gitproxy).
//
// GitHub's Git LFS: the batch API is on github.com (through the vault, with
// the token). The objects themselves are moved on presigned, short-lived
// links to GitHub's storage hosts, which git-lfs on the Mac follows
// directly; the vault never sends its token there and needs no network rule
// for them (lab e13, G6). So the GitHub preset is github.com only.

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/dlebee/credential-vault/src/core/vault"
)

type gitPreset struct {
	ID       string   `json:"id"`
	Name     string   `json:"name"`
	Host     string   `json:"host"`     // the entry's name and main host
	Patterns []string `json:"patterns"` // every host that gets the token
	Tokens   []string `json:"tokens"`   // token sources it may use: "gh", "vault"
	Note     string   `json:"note,omitempty"`
	user     string   // Basic user sent with the token
	aliases  []gitAlias
}

// gitAlias is a remote prefix that always goes through the vault: alias
// "vault-github:" stands for path "github.com/" on the local listener. An
// empty path means the remote names its host: vault-x:<host>/<repo>.
type gitAlias struct {
	Alias string `json:"alias"`
	Path  string `json:"path"`
}

var gitPresets = []gitPreset{
	{ID: "github", Name: "GitHub", Host: "github.com", Patterns: []string{"github.com"}, Tokens: []string{"gh", "vault"},
		Note:    "Git LFS objects move on GitHub's presigned storage links straight from your Mac; the vault's token never goes there.",
		aliases: []gitAlias{{"vault-github:", "github.com/"}}},
	{ID: "gitlab", Name: "GitLab", Host: "gitlab.com", Patterns: []string{"gitlab.com"}, Tokens: []string{"vault"}, user: "oauth2",
		aliases: []gitAlias{{"vault-gitlab:", "gitlab.com/"}}},
	{ID: "bitbucket", Name: "Bitbucket", Host: "bitbucket.org", Patterns: []string{"bitbucket.org"}, Tokens: []string{"vault"}, user: "x-token-auth",
		Note:    "Use a repository, project or workspace access token.",
		aliases: []gitAlias{{"vault-bitbucket:", "bitbucket.org/"}}},
	{ID: "azure-devops", Name: "Azure DevOps", Host: "dev.azure.com", Patterns: []string{"dev.azure.com", "*.visualstudio.com"}, Tokens: []string{"az", "vault"}, user: "pat",
		Note:    "Older organization URLs (<org>.visualstudio.com) go through the vault as vault-visualstudio:<org>.visualstudio.com/<project>/_git/<repo>.",
		aliases: []gitAlias{{"vault-azure:", "dev.azure.com/"}, {"vault-visualstudio:", ""}}},
}

func presetByID(id string) (gitPreset, bool) {
	for _, p := range gitPresets {
		if p.ID == id {
			return p, true
		}
	}
	return gitPreset{}, false
}

var labelRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// validHostPattern checks a custom host pattern: an exact host name
// (optionally :port), "*.example.com" (exactly one more label) or
// "**.example.com" (any depth), as runner.Match reads them. A bare * or **,
// a wildcard anywhere else, or fewer than two labels after the wildcard is
// refused, so a pattern can't cover a whole top-level domain.
func validHostPattern(p string) (string, error) {
	p = strings.ToLower(strings.TrimSpace(p))
	p = strings.TrimPrefix(strings.TrimPrefix(p, "https://"), "http://")
	p = strings.TrimSuffix(p, "/")
	if p == "" {
		return "", errors.New("type a host, such as git.example.com or *.example.com")
	}
	rest := p
	wild := ""
	switch {
	case strings.HasPrefix(p, "**."):
		wild, rest = "**.", p[3:]
	case strings.HasPrefix(p, "*."):
		wild, rest = "*.", p[2:]
	case p == "*" || p == "**":
		return "", fmt.Errorf("%q would send the token to every host: name a domain, such as *.example.com", p)
	}
	host, port, hasPort := strings.Cut(rest, ":")
	if hasPort {
		if wild != "" {
			return "", fmt.Errorf("%q: a wildcard pattern can't name a port", p)
		}
		if !regexp.MustCompile(`^[0-9]{1,5}$`).MatchString(port) {
			return "", fmt.Errorf("%q: bad port", p)
		}
	}
	if strings.Contains(host, "*") {
		return "", fmt.Errorf("%q: a wildcard may only start the pattern (*.example.com or **.example.com)", p)
	}
	labels := strings.Split(host, ".")
	for _, l := range labels {
		if !labelRE.MatchString(l) {
			return "", fmt.Errorf("%q isn't a host name", p)
		}
	}
	if len(labels) < 2 {
		if wild != "" {
			return "", fmt.Errorf("%q covers a whole top-level domain: name at least two labels after the wildcard, such as %sexample.com", p, wild)
		}
		return "", fmt.Errorf("%q isn't a full host name, such as git.example.com", p)
	}
	return p, nil
}

func isWildcard(p string) bool { return strings.HasPrefix(p, "*") }

// normalizeGitHost fills an entry from its preset, or checks its custom
// pattern. Entries from before presets (Preset "") are read as the preset
// with the same single host, else as a custom host.
func normalizeGitHost(h vault.GitHost) (vault.GitHost, error) {
	if h.Preset == "" {
		h.Preset = "custom"
		for _, p := range gitPresets {
			if p.Host == strings.ToLower(h.Host) && len(p.Patterns) == 1 {
				h.Preset = p.ID
			}
		}
	}
	var orgs []string
	for _, o := range h.Orgs {
		o = strings.ToLower(strings.TrimSpace(o))
		if o == "" || has(orgs, o) {
			continue
		}
		if !gitOrgRE.MatchString(o) {
			return h, fmt.Errorf("%q isn't an Azure DevOps organization name", o)
		}
		orgs = append(orgs, o)
	}
	h.Orgs = orgs
	if len(orgs) > 0 && h.Preset != "azure-devops" {
		return h, errors.New("organizations are only for Azure DevOps")
	}
	if h.Token != "gh" && h.Token != "vault" && h.Token != "az" {
		return h, fmt.Errorf("%s: pick where its token comes from", h.Host)
	}
	if h.Preset == "custom" {
		p, err := validHostPattern(h.Host)
		if err != nil {
			return h, err
		}
		h.Host, h.Patterns = p, []string{p}
		if h.Token != "vault" {
			return h, fmt.Errorf("%s: a CLI sign-in only works with its own preset (GitHub, Azure DevOps); use a token set in the Shell", p)
		}
		return h, nil
	}
	p, ok := presetByID(h.Preset)
	if !ok {
		return h, fmt.Errorf("unknown git host preset %q", h.Preset)
	}
	if !has(p.Tokens, h.Token) {
		return h, fmt.Errorf("%s can't use that token source; pick one it offers", p.Name)
	}
	h.Host, h.Patterns = p.Host, append([]string{}, p.Patterns...)
	return h, nil
}

// tokenKey names an entry's token file in the vault, /root/.cv/git/tokens/<key>.
func tokenKey(h vault.GitHost) string {
	if h.Preset != "" && h.Preset != "custom" {
		return h.Preset
	}
	return strings.NewReplacer("*", "_", ":", "_").Replace(h.Host)
}

func gitUser(h vault.GitHost) string {
	if p, ok := presetByID(h.Preset); ok {
		return p.user
	}
	return ""
}

// aliasesOf: the remote prefixes for an entry. A custom exact host gets
// vault-<host>:, a custom wildcard vault-<domain>:<host>/<repo>.
func aliasesOf(h vault.GitHost) []gitAlias {
	if p, ok := presetByID(h.Preset); ok {
		return p.aliases
	}
	dash := strings.NewReplacer(".", "-", ":", "-")
	if isWildcard(h.Host) {
		return []gitAlias{{"vault-" + dash.Replace(strings.TrimLeft(h.Host, "*.")) + ":", ""}}
	}
	return []gitAlias{{"vault-" + dash.Replace(h.Host) + ":", h.Host + "/"}}
}

func presetName(h vault.GitHost) string {
	if p, ok := presetByID(h.Preset); ok {
		return p.Name
	}
	return "Custom"
}

// gitEntryView is one entry as the Git tab shows it.
type gitEntryView struct {
	vault.GitHost
	Name         string     `json:"name"`
	Aliases      []gitAlias `json:"aliases"`
	TokenFile    string     `json:"tokenFile,omitempty"`    // where "token set in the Shell" lives in the vault
	TokenCommand string     `json:"tokenCommand,omitempty"` // what to run in the vault's Shell to set it
	Wildcard     bool       `json:"wildcard,omitempty"`     // some hosts route only through an alias
}

func entryView(h vault.GitHost) gitEntryView {
	v := gitEntryView{GitHost: h, Name: presetName(h), Aliases: aliasesOf(h)}
	v.URL, v.Upstreams = "", nil
	for _, p := range h.HostPatterns() {
		if isWildcard(p) {
			v.Wildcard = true
		}
	}
	if h.Token == "vault" {
		v.TokenFile = "/root/.cv/git/tokens/" + tokenKey(h)
		v.TokenCommand = "cv-git-token " + tokenKey(h)
	}
	return v
}
