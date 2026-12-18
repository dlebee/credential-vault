package main

// Add to Claude Desktop: a Desktop Extension (.mcpb, a zip with a
// manifest.json) for one pairing, built from what is compiled into this
// binary and stamped with the app's version. Opening it in Claude shows
// Claude's own install dialog. Its server is a small script that runs this
// app's launcher (`credential-vault mcp`, stdio) with the pairing's code in
// CV_MCP_TOKEN, so nothing has to be typed or pasted. Settings compares the
// version Claude has installed with the app's and offers to update it.

import (
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed mcpb-icon.png
var mcpbIcon []byte

const mcpbLong = `credential-vault keeps your cloud, Kubernetes and git credentials in **locked vaults** on this Mac. Each vault is a small Linux VM whose disk only opens with Touch ID.

With this extension, Claude can:

- **list your vaults** and what each one reaches: accounts, Kubernetes contexts, git hosts;
- **ask you to unlock one**, with a short reason. macOS shows a Touch ID prompt naming the vault and quoting the reason, and nothing opens unless you touch;
- **lock a vault** when it's done.

Claude never sees a credential, token or command output. Once a vault is open, Claude uses your normal tools (kubectl, git, az, gh) until the vault locks itself again.

Needs the credential-vault app running, with MCP turned on in Settings → MCP.`

// buildMCPB writes ~/.cv/mcp/<slug>.mcpb (0600) and returns its path.
func buildMCPB(id string) (string, error) {
	r, err := showPairing(id)
	if err != nil {
		return "", err
	}
	manifest := map[string]any{
		"manifest_version": "0.3",
		"name":             "credential-vault",
		"display_name":     "credential-vault",
		"version":          appVersion(),
		"description":      "See your locked credential vaults and ask to unlock one, always with Touch ID on this Mac.",
		"long_description": mcpbLong,
		"author":           map[string]any{"name": "David Lebee", "url": "https://github.com/dlebee"},
		"icon":             "icon.png",
		"homepage":         "https://github.com/dlebee/credential-vault",
		"documentation":    "https://github.com/dlebee/credential-vault/blob/main/docs/mcp.md",
		"support":          "https://github.com/dlebee/credential-vault/issues",
		"repository":       map[string]any{"type": "git", "url": "https://github.com/dlebee/credential-vault"},
		"license":          "Apache-2.0",
		"keywords":         []string{"credentials", "vault", "touch id", "kubernetes", "kubectl", "git", "azure", "security"},
		"tools":            mcpbTools(),
		"server": map[string]any{
			"type":        "binary",
			"entry_point": "server/credential-vault-mcp",
			"mcp_config": map[string]any{
				"command": "${__dirname}/server/credential-vault-mcp",
				"args":    []string{},
				"env":     map[string]string{"CV_MCP_TOKEN": r.Code},
			},
		},
		"compatibility": map[string]any{"platforms": []string{"darwin"}},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	script := fmt.Sprintf("#!/bin/sh\n# Runs credential-vault's MCP launcher for the pairing %q.\nexec %s mcp\n", r.Pair.Name, shellQuote(r.Helper))

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name string, mode os.FileMode, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: time.Now()}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	if err := add("manifest.json", 0o644, mb); err != nil {
		return "", err
	}
	if err := add("server/credential-vault-mcp", 0o755, []byte(script)); err != nil {
		return "", err
	}
	if err := add("icon.png", 0o644, mcpbIcon); err != nil {
		return "", err
	}
	if err := zw.Close(); err != nil {
		return "", err
	}
	path := filepath.Join(mcpDir(), slug(r.Pair.Name)+".mcpb")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, buf.Bytes(), 0o600); err != nil {
		return "", err
	}
	return path, os.Rename(tmp, path)
}

// shellQuote quotes s for /bin/sh.
func shellQuote(s string) string {
	out := "'"
	for _, r := range s {
		if r == '\'' {
			out += `'\''`
		} else {
			out += string(r)
		}
	}
	return out + "'"
}

var (
	versionOnce sync.Once
	versionStr  string
)

// appVersion is the helper's CFBundleShortVersionString (the app's
// version), or 0.0.0 outside an app bundle.
func appVersion() string {
	versionOnce.Do(func() {
		versionStr = "0.0.0"
		b, err := os.ReadFile(filepath.Join(filepath.Dir(helperPath()), "..", "Info.plist"))
		if err != nil {
			return
		}
		if m := regexp.MustCompile(`<key>CFBundleShortVersionString</key>\s*<string>([^<]+)</string>`).FindSubmatch(b); m != nil {
			versionStr = string(m[1])
		}
	})
	return versionStr
}

// desktopExt is what Claude Desktop has installed of ours.
type desktopExt struct {
	Installed bool   `json:"installed"`
	Version   string `json:"version,omitempty"` // installed
	Current   string `json:"current"`           // the app's
	Pair      string `json:"pair,omitempty"`    // the pairing its code belongs to
}

// claudeExtensionsDir is where Claude Desktop unpacks extensions.
var claudeExtensionsDir = func() string {
	h, _ := os.UserHomeDir()
	return filepath.Join(h, "Library", "Application Support", "Claude", "Claude Extensions")
}

// installedDesktopExt reads (never writes) Claude Desktop's copy of our
// extension: its version, and which pairing its code is (by hash only).
func installedDesktopExt() desktopExt {
	d := desktopExt{Current: appVersion()}
	ms, _ := filepath.Glob(filepath.Join(claudeExtensionsDir(), "*", "manifest.json"))
	for _, p := range ms {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var m struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Server  struct {
				MCPConfig struct {
					Env map[string]string `json:"env"`
				} `json:"mcp_config"`
			} `json:"server"`
		}
		if json.Unmarshal(b, &m) != nil || m.Name != "credential-vault" {
			continue
		}
		d.Installed, d.Version = true, m.Version
		if p, ok := pairFor(m.Server.MCPConfig.Env["CV_MCP_TOKEN"]); ok {
			d.Pair = p.ID
		}
	}
	return d
}

// mcpbTools lists the server's tools for Claude's extension page: each
// tool's first sentence.
func mcpbTools() []map[string]string {
	var out []map[string]string
	for _, t := range mcpTools {
		d := t.Desc
		if i := strings.Index(d, ". "); i > 0 {
			d = d[:i+1]
		}
		out = append(out, map[string]string{"name": t.Name, "description": d})
	}
	return out
}
