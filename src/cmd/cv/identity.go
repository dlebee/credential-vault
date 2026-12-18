package main

// The identity card: which accounts each vault was last seen signed in as,
// so a paired MCP client (and the app) can tell vaults apart while they're
// locked. Names and emails only, never access: no tokens, no tenant or
// subscription IDs, no raw command output. Facts come from the fixed
// sign-in checks the app already runs (github-status, azure-account,
// do-account, linode-account), the vault's kube contexts and its git hosts.
//
// ~/.cv/vaults/<v>/identity.json, 0600, inside the vault's own folder, so
// Destroy and Reset remove it with the vault.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
)

// idFact is one plugin's line on the card.
type idFact struct {
	Account  string    `json:"account,omitempty"` // a login or email
	Detail   []string  `json:"detail,omitempty"`  // subscription and tenant names, contexts, git hosts
	LastSeen time.Time `json:"lastSeen"`
}

// identity is keyed by plugin: github-cli, azure-cli, digitalocean, linode,
// kube-context, git.
type identity map[string]idFact

// idFactView is a fact as the app and MCP clients get it.
type idFactView struct {
	Plugin   string    `json:"plugin"`
	Account  string    `json:"account,omitempty"`
	Detail   []string  `json:"detail,omitempty"`
	LastSeen time.Time `json:"lastSeen"`
}

// refreshIdentityOnUnlock runs the sign-in checks in the background after
// each unlock. Unit tests with the fake runner turn it off so the commands
// they count aren't mixed with these.
var refreshIdentityOnUnlock = true

var idMu sync.Mutex // one writer per process

func identityPath(name string) string {
	return filepath.Join(vault.Home(), "vaults", name, "identity.json")
}

func loadIdentity(name string) identity {
	id := identity{}
	if b, err := os.ReadFile(identityPath(name)); err == nil {
		json.Unmarshal(b, &id)
	}
	return id
}

// identityViews is the card in a stable order, for status and MCP.
func identityViews(name string) []idFactView {
	id := loadIdentity(name)
	var out []idFactView
	for p, f := range id {
		out = append(out, idFactView{Plugin: p, Account: f.Account, Detail: f.Detail, LastSeen: f.LastSeen})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Plugin < out[j].Plugin })
	return out
}

// setIdentity records (f non-nil) or clears (f nil) one plugin's fact. It
// returns whether anything changed besides the last-seen time.
func setIdentity(name, plugin string, f *idFact) bool {
	idMu.Lock()
	defer idMu.Unlock()
	dir := filepath.Dir(identityPath(name))
	if _, err := os.Stat(filepath.Join(dir, "vault.json")); err != nil {
		return false // no such vault (destroyed meanwhile): don't make its folder again
	}
	id := loadIdentity(name)
	old, had := id[plugin]
	changed := false
	if f == nil {
		if !had {
			return false
		}
		delete(id, plugin)
		changed = true
	} else {
		f.LastSeen = time.Now().UTC().Truncate(time.Second)
		changed = !had || old.Account != f.Account || strings.Join(old.Detail, "\n") != strings.Join(f.Detail, "\n")
		id[plugin] = *f
	}
	if len(id) == 0 {
		os.Remove(identityPath(name))
		return changed
	}
	b, _ := json.MarshalIndent(id, "", "  ")
	tmp := identityPath(name) + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o600) == nil {
		os.Rename(tmp, identityPath(name))
	}
	return changed
}

// recordIdentity is setIdentity, audited when the card changes. The audit
// says which plugin changed, never the names.
func (e *engine) recordIdentity(name, plugin string, f *idFact) {
	if !setIdentity(name, plugin, f) {
		return
	}
	ev := "identity updated"
	if f == nil {
		ev = "identity cleared"
	}
	record(e.log, "vault.identity", name, nil, map[string]string{"event": ev, "plugin": plugin})
}

var (
	ghAccountRE = regexp.MustCompile(`(?:account|Logged in to github\.com as) ([A-Za-z0-9][A-Za-z0-9-]{0,38})\b`)
	emailRE     = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]+$`)
)

// signInPlugin is the plugin each sign-in check belongs to.
var signInPlugin = map[string]string{
	"github-status":  "github-cli",
	"azure-account":  "azure-cli",
	"do-account":     "digitalocean",
	"linode-account": "linode",
}

// parseSignIn reads one sign-in check's output. ok false: no answer either
// way (not installed, no network), so the card is left alone. f nil with
// ok true: signed out.
func parseSignIn(op string, exit int, lines []string) (f *idFact, ok bool) {
	all := strings.Join(lines, "\n")
	low := strings.ToLower(all)
	switch op {
	case "github-status":
		// The output has a masked token line: take the login only.
		if m := ghAccountRE.FindStringSubmatch(all); exit == 0 && m != nil {
			return &idFact{Account: m[1]}, true
		}
		if strings.Contains(low, "not logged") {
			return nil, true
		}
	case "azure-account":
		var a struct {
			Name   string `json:"name"`
			Tenant string `json:"tenantDisplayName"`
			User   struct {
				Name string `json:"name"`
			} `json:"user"`
		}
		if exit == 0 && json.Unmarshal([]byte(all), &a) == nil && a.User.Name != "" {
			f := &idFact{Account: a.User.Name}
			if a.Name != "" {
				f.Detail = append(f.Detail, "subscription: "+a.Name)
			}
			if a.Tenant != "" {
				f.Detail = append(f.Detail, "tenant: "+a.Tenant)
			}
			return f, true
		}
		if exit != 0 && strings.Contains(low, "az login") {
			return nil, true
		}
	case "do-account":
		if exit == 0 && len(lines) > 0 {
			fs := strings.Fields(lines[0])
			if len(fs) > 0 && emailRE.MatchString(fs[0]) {
				f := &idFact{Account: fs[0]}
				if len(fs) > 1 {
					f.Detail = []string{"status: " + fs[1]}
				}
				return f, true
			}
		}
		if exit != 0 && (strings.Contains(low, "access token") || strings.Contains(low, "auth init") || strings.Contains(low, "unable to authenticate")) {
			return nil, true
		}
	case "linode-account":
		if exit == 0 {
			for _, l := range lines {
				if l = strings.TrimSpace(l); emailRE.MatchString(l) {
					return &idFact{Account: l}, true
				}
			}
		}
		if exit != 0 && linodeNotSignedIn(all) {
			return nil, true
		}
	}
	return nil, false
}

// noteSignIn updates the card after a sign-in check ran (for the app or
// after an unlock).
func (e *engine) noteSignIn(name, op string, exit int, lines []string) {
	plugin, isCheck := signInPlugin[op]
	if !isCheck {
		return
	}
	if f, ok := parseSignIn(op, exit, lines); ok {
		e.recordIdentity(name, plugin, f)
	}
}

// noteGitIdentity puts the vault's git hosts and Azure DevOps orgs on the
// card. They are its own settings, so always current.
func (e *engine) noteGitIdentity(name string) {
	st, ok := statusOf(name)
	if !ok {
		return
	}
	g := st.GitOf()
	if !has(st.Providers, "git") || !g.HTTPS || len(g.Hosts) == 0 {
		e.recordIdentity(name, "git", nil)
		return
	}
	var d []string
	for _, h := range g.Hosts {
		d = append(d, h.Host)
		for _, o := range h.Orgs {
			d = append(d, "Azure DevOps org: "+o)
		}
	}
	e.recordIdentity(name, "git", &idFact{Detail: d})
}

// noteKubeIdentity puts the vault's kube context names on the card.
func (e *engine) noteKubeIdentity(name string, ctxs []string) {
	if len(ctxs) == 0 {
		e.recordIdentity(name, "kube-context", nil)
		return
	}
	e.recordIdentity(name, "kube-context", &idFact{Detail: append([]string(nil), ctxs...)})
}

// refreshIdentity runs the sign-in check of each plugin the vault has, the
// same fixed, audited commands the app's plugin tabs run. Started after an
// unlock.
func (e *engine) refreshIdentity(name string) {
	ps, _ := providersOf(name)
	for op, plugin := range signInPlugin {
		if has(ps, plugin) {
			e.runInWith(request{Op: op, Vault: name}, nil)
		}
	}
}

// forgetPlugin clears a removed plugin's fact (its sign-in is deleted with it).
func (e *engine) forgetPlugin(name, plugin string) {
	e.recordIdentity(name, plugin, nil)
}
