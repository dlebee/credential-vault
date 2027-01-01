package engine

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// ToolUse says which vault a tool on the computer uses now, and which other
// open vaults it could use.
type ToolUse struct {
	Plugin string `json:"plugin"`
	Tool   string `json:"tool"`
	Vault  string `json:"vault"`
	// Over are the vaults that come after it in the person's order.
	Over []string `json:"over,omitempty"`
	// For is the git host or the server two vaults share. Empty for a tool
	// that uses one vault for everything.
	For string `json:"for,omitempty"`
}

// ToolUses lists what the tools that can use one vault only use now: az, gh
// and wrangler, and git and ssh for each host that two open vaults have.
func (e *Engine) ToolUses() []ToolUse {
	if e == nil || !e.canCheck() {
		return nil
	}
	open := func(names []string) []string {
		return slices.DeleteFunc(names, func(v string) bool { return !e.isOpen(v) })
	}
	filled := func(parts ...string) bool {
		fi, err := os.Stat(filepath.Join(append([]string{e.root, "exports"}, parts...)...))
		return err == nil && fi.Size() > 0
	}
	var out []ToolUse
	add := func(plugin, tool, what string, vaults []string) {
		if len(vaults) > 0 {
			out = append(out, ToolUse{Plugin: plugin, Tool: tool, Vault: vaults[0], Over: vaults[1:], For: what})
		}
	}
	// As cmd/cv/az.go and the apps' ghlink.go choose.
	add(azPlugin, "az", "", slices.DeleteFunc(open(e.switchVaults(azPlugin)), func(v string) bool { return !filled(azPlugin, "az", v, "proxy") }))
	e.mu.Lock()
	all := make([]string, 0, len(e.open))
	for v := range e.open {
		all = append(all, v)
	}
	e.mu.Unlock()
	add("github-cli", "gh", "", slices.DeleteFunc(e.inOrder(all), func(v string) bool { return !filled("github-cli", "gh", v, "config.yml") }))
	add(wranglerPlugin, "wrangler", "", open(e.switchVaults(wranglerPlugin)))

	shared := func(plugin, tool string, vaults []string, of func(vault string) []string) {
		at := map[string][]string{}
		for _, v := range vaults {
			for _, h := range of(v) {
				if !slices.Contains(at[h], v) {
					at[h] = append(at[h], v)
				}
			}
		}
		var hosts []string
		for h, vs := range at {
			if len(vs) > 1 {
				hosts = append(hosts, h)
			}
		}
		slices.Sort(hosts)
		for _, h := range hosts {
			add(plugin, tool, h, at[h])
		}
	}
	shared(gitPlugin, "git", open(e.switchVaults(gitPlugin)), func(v string) []string {
		var hosts []string
		for _, u := range e.gitHosts(v) {
			if h, ok := strings.CutPrefix(u, "https://"); ok {
				hosts = append(hosts, strings.TrimSuffix(h, "/"))
			}
		}
		return hosts
	})
	shared(sshPlugin, "ssh", open(e.inOrder(e.sshVaults())), func(v string) []string {
		var hosts []string
		on, _, _ := e.sshHosts(v)
		for _, h := range on {
			hosts = append(hosts, strings.ToLower(h.Host))
		}
		return hosts
	})
	return out
}
