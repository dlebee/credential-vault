package main

// MCP settings: MCP is off until the user turns it on (Settings → MCP),
// and each pairing can be switched off without unpairing it.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
