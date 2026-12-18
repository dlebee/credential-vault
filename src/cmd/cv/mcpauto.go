package main

// MCP without pairing. MCP is off until the user turns it on (Settings →
// MCP). While it is on, `credential-vault mcp` with no token connects as
// the client it says it is (initialize's clientInfo): the engine keeps a
// record per client name, listed in Settings, where the user can turn a
// client off or forget it. Nothing a client is let in to do needs trust:
// reads return names only, and every unlock still asks for Touch ID,
// naming the client and its reason.

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type mcpSettings struct {
	Enabled bool `json:"enabled"`
}

func mcpSettingsPath() string { return filepath.Join(mcpDir(), "settings.json") }

func loadMCPSettings() mcpSettings {
	var s mcpSettings
	if b, err := os.ReadFile(mcpSettingsPath()); err == nil {
		json.Unmarshal(b, &s)
	}
	return s
}

func mcpEnabled() bool { return loadMCPSettings().Enabled }

func saveMCPSettings(s mcpSettings) error {
	if err := os.MkdirAll(mcpDir(), 0o700); err != nil {
		return err
	}
	os.Chmod(mcpDir(), 0o700)
	b, _ := json.MarshalIndent(s, "", "  ")
	tmp := mcpSettingsPath() + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, mcpSettingsPath())
}

// knownClients maps what well-known clients call themselves to the name the
// prompt shows.
var knownClients = map[string]string{
	"claude-code": "Claude Code",
	"claude-ai":   "Claude",
	"cursor":      "Cursor",
	"codex":       "Codex",
	"vscode":      "VS Code",
}

// clientDisplayName turns initialize's clientInfo.name into a name that is
// safe in a Touch ID prompt: known names are mapped, anything else keeps
// only the characters a typed name may have.
func clientDisplayName(ci string) string {
	ci = strings.TrimSpace(ci)
	if n, ok := knownClients[strings.ToLower(ci)]; ok {
		return n
	}
	var b strings.Builder
	for _, r := range ci {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(" .-_()+", r):
			b.WriteRune(r)
		}
	}
	n := strings.Join(strings.Fields(b.String()), " ")
	if len(n) > nameMaxRune {
		n = strings.TrimSpace(n[:nameMaxRune])
	}
	if c, err := cleanClientName(n); err == nil {
		return c
	}
	return "An MCP client"
}

// autoPair finds or makes the record for a client that connected without a
// token. A client the user turned off is refused.
func autoPair(ciName string) (mcpPair, error) {
	n := clientDisplayName(ciName)
	pairsMu.Lock()
	defer pairsMu.Unlock()
	ps := loadPairs()
	for _, p := range ps {
		if p.Auto && nameKey(p.Name) == nameKey(n) {
			if p.Off {
				return p, fmt.Errorf("%s is turned off in credential-vault → Settings → MCP", p.Name)
			}
			return p, nil
		}
	}
	shown := n
	for _, p := range ps { // a paired client (token) already has that name
		if !p.Auto && nameKey(p.Name) == nameKey(n) {
			shown = n + " (no token)"
		}
	}
	var idb [6]byte
	rand.Read(idb[:])
	p := mcpPair{ID: hex.EncodeToString(idb[:]), Name: shown, Auto: true, Unlock: true, Lock: true,
		PairedAt: time.Now().UTC().Truncate(time.Second)}
	return p, savePairs(append(ps, p))
}

// pairByID is the record as it is now, for the per-message re-check.
func pairByID(id string) (mcpPair, bool) {
	pairsMu.Lock()
	defer pairsMu.Unlock()
	for _, p := range loadPairs() {
		if p.ID == id {
			return p, true
		}
	}
	return mcpPair{}, false
}

// setClientOff turns a client off (or back on). Off closes its sessions at
// once; no Touch ID, since off only takes access away, and on lets it ask
// again, every unlock still needing a touch.
func (e *engine) setClientOff(id string, off bool) error {
	pairsMu.Lock()
	ps := loadPairs()
	var name string
	found := false
	for i := range ps {
		if ps[i].ID == id {
			ps[i].Off, name, found = off, ps[i].Name, true
		}
	}
	var err error
	if !found {
		err = fmt.Errorf("no such client")
	} else {
		err = savePairs(ps)
	}
	pairsMu.Unlock()
	what := "mcp.client-on"
	if off {
		what = "mcp.client-off"
	}
	recordAs(e.log, "you", what, "", err, map[string]string{"client": name, "pair": id})
	if err == nil && off {
		e.mcp.closeSessions(id)
	}
	return err
}

// setMCPEnabled turns the MCP server on or off. Off closes every session.
func (e *engine) setMCPEnabled(on bool) error {
	err := saveMCPSettings(mcpSettings{Enabled: on})
	what := "mcp.on"
	if !on {
		what = "mcp.off"
	}
	recordAs(e.log, "you", what, "", err, nil)
	if err == nil {
		select {
		case e.mcpChanged <- struct{}{}:
		default:
		}
	}
	return err
}

// mcpAddCommand is the one line the app shows for Claude Code.
func mcpAddCommand() string {
	return fmt.Sprintf("claude mcp add credential-vault -- %s mcp", shellQuoteAlways(helperPath()))
}

func shellQuoteAlways(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`").Replace(s) + `"`
}
