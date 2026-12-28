package main

import (
	"fmt"
	"regexp"
	"strings"
)

const (
	// tokenAuto: the plugin that signs in to the host, else a pasted token.
	tokenAuto  = "auto"
	tokenPaste = "paste"
	// Older names, read as auto.
	tokenGH    = "gh"
	tokenAZ    = "az"
	pushDenied = "denied"
	pushAllow  = "allowed"
	// customName is the label of a host that is not a built-in service.
	customName = "Custom"
)

// Host is one git host this vault serves.
type Host struct {
	// ID is the table row id, such as "github".
	ID string `json:"id"`
	// Name is the label shown on the Hosts tab.
	Name string `json:"name"`
	// Patterns are exact hosts or *.domain names this entry covers.
	Patterns []string `json:"patterns"`
	// Token is the token source: auto or paste.
	Token string `json:"token"`
	// Push is denied or allowed.
	Push string `json:"push"`
	// Off means the person turned this host off on the Hosts tab: git on
	// the Mac is not sent here for it and the proxy refuses it.
	Off bool `json:"off,omitempty"`
}

var hostNameRE = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)
var wildHostRE = regexp.MustCompile(`^\*\.([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func validPattern(p string) bool {
	p = strings.ToLower(strings.TrimSpace(p))
	if p == "" || p == "*" {
		return false
	}
	if strings.HasPrefix(p, "*.") {
		return wildHostRE.MatchString(p)
	}
	return hostNameRE.MatchString(p)
}

func matchPattern(pattern, host string) bool {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	host = strings.ToLower(strings.TrimSpace(host))
	if pattern == "" || host == "" {
		return false
	}
	if pattern == host {
		return true
	}
	if strings.HasPrefix(pattern, "*.") {
		suffix := pattern[1:] // .example.com
		if !strings.HasSuffix(host, suffix) {
			return false
		}
		rest := strings.TrimSuffix(host, suffix)
		return rest != "" && !strings.Contains(rest, ".")
	}
	return false
}

func (h Host) covers(host string) bool {
	for _, p := range h.Patterns {
		if matchPattern(p, host) {
			return true
		}
	}
	return false
}

// lookupHost finds the row for a host. A row that names the host exactly
// decides before any *.domain row, wherever it is in the list, so its
// off and push switches and its token are the ones used.
func lookupHost(hosts []Host, name string) (Host, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	if name == "" {
		return Host{}, false
	}
	for _, h := range hosts {
		for _, p := range h.Patterns {
			if strings.ToLower(strings.TrimSpace(p)) == name {
				return h, true
			}
		}
	}
	for _, h := range hosts {
		if h.covers(name) {
			return h, true
		}
	}
	return Host{}, false
}

func hostFromPattern(pattern string) (Host, error) {
	pattern = strings.ToLower(strings.TrimSpace(pattern))
	if !validPattern(pattern) {
		return Host{}, fmt.Errorf("invalid host pattern %q", pattern)
	}
	id, name, token := presetFor(pattern)
	return Host{
		ID:       id,
		Name:     name,
		Patterns: []string{pattern},
		Token:    token,
		Push:     pushDenied,
	}, nil
}

func presetFor(pattern string) (id, name, token string) {
	switch pattern {
	case "github.com":
		return "github", "GitHub", tokenAuto
	case "gitlab.com":
		return "gitlab", "GitLab", tokenAuto
	case "bitbucket.org":
		return "bitbucket", "Bitbucket", tokenAuto
	case "dev.azure.com", "*.visualstudio.com":
		return "azure-devops", "Azure DevOps", tokenAuto
	default:
		id = strings.ReplaceAll(strings.TrimPrefix(pattern, "*."), ".", "-")
		id = strings.ReplaceAll(id, "*", "wild")
		if id == "" || id[0] < 'a' || id[0] > 'z' {
			id = "h-" + id
		}
		return id, customName, tokenAuto
	}
}

// tokenSource reads a token source, old names included.
func tokenSource(s string) (string, bool) {
	switch s {
	case tokenAuto, tokenGH, tokenAZ:
		return tokenAuto, true
	case tokenPaste:
		return tokenPaste, true
	}
	return "", false
}

func defaultHosts(patterns []string) []Host {
	var out []Host
	seen := map[string]bool{}
	azure := Host{ID: "azure-devops", Name: "Azure DevOps", Token: tokenAuto, Push: pushDenied}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		if p == "dev.azure.com" || p == "*.visualstudio.com" {
			azure.Patterns = append(azure.Patterns, p)
			continue
		}
		h, err := hostFromPattern(p)
		if err != nil {
			continue
		}
		out = append(out, h)
	}
	if len(azure.Patterns) > 0 {
		out = append(out, azure)
	}
	return out
}

func mergeHosts(stored, fromVars []Host) []Host {
	byID := map[string]Host{}
	order := []string{}
	for _, h := range stored {
		if h.ID == "" {
			continue
		}
		byID[h.ID] = h
		order = append(order, h.ID)
	}
	for _, h := range fromVars {
		if old, ok := byID[h.ID]; ok {
			old.Patterns = unionPatterns(old.Patterns, h.Patterns)
			byID[h.ID] = old
			continue
		}
		byID[h.ID] = h
		order = append(order, h.ID)
	}
	out := make([]Host, 0, len(order))
	seen := map[string]bool{}
	for _, id := range order {
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, byID[id])
	}
	return out
}

func unionPatterns(a, b []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, p := range append(append([]string{}, a...), b...) {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	return out
}
