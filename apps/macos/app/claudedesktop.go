package main

import (
	"archive/zip"
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/dlebee/credential-vault/core/mcp"
)

// The Claude Desktop extension (.mcpb, a zip with a manifest.json). Its
// script runs this app's helper as the "Claude Desktop" pairing, reading the
// helper path and the pairing's code file from this app's data folder. It
// holds no secret: the code stays in <root>/mcp/claude-desktop.token.

//go:embed mcpb-icon.png
var mcpbIcon []byte

// DesktopExtVersion is the extension version this app installs. It is above
// the previous app's 0.0.x, so Claude offers it as an update.
const DesktopExtVersion = "0.1.0"

const desktopExtName = "credential-vault"

const mcpbLong = `credential-vault keeps your cloud, Kubernetes and git credentials in **locked vaults** on this Mac. Each vault is a small Linux VM whose disk only opens with Touch ID.

With this extension, Claude can:

- **list your vaults** and what each one reaches: accounts, Kubernetes contexts, git hosts;
- **ask you to unlock one**, with a short reason. macOS shows a Touch ID prompt naming the vault and quoting the reason, and nothing opens unless you touch;
- **lock a vault** when it's done.

Claude never sees a credential, token or command output.

Needs the Credential Vault app running, with MCP turned on in Settings → MCP.`

// desktopScript is the extension's server: it finds the app through the
// helper pointer the app writes at start, so it follows the app if it moves.
func desktopScript(root string) string {
	return `#!/bin/sh
# credential-vault's MCP server for Claude Desktop (pairing "Claude Desktop").
home="${CV_HOME:-` + shellWord(root) + `}"
helper="$(cat "$home/run/helper" 2>/dev/null)"
if [ ! -x "$helper" ]; then
  echo "credential-vault: open the Credential Vault app, then restart Claude" >&2
  exit 1
fi
exec "$helper" mcp --token-file "$home/mcp/claude-desktop.token"
`
}

// BuildDesktopExtension returns the .mcpb for this app's data folder.
func BuildDesktopExtension(root string) ([]byte, error) {
	if root == "" || !filepath.IsAbs(root) {
		return nil, errors.New("data folder is not an absolute path")
	}
	var tools []map[string]string
	for _, t := range mcp.Tools {
		d := t.Desc
		if i := strings.Index(d, ". "); i > 0 {
			d = d[:i+1]
		}
		tools = append(tools, map[string]string{"name": t.Name, "description": d})
	}
	manifest := map[string]any{
		"manifest_version": "0.3",
		"name":             desktopExtName,
		"display_name":     "credential-vault",
		"version":          DesktopExtVersion,
		"description":      "See your locked credential vaults and ask to unlock one, always with your approval on this Mac.",
		"long_description": mcpbLong,
		"author":           map[string]any{"name": "credential-vault", "url": "https://github.com/dlebee/credential-vault"},
		"icon":             "icon.png",
		"homepage":         "https://github.com/dlebee/credential-vault",
		"repository":       map[string]any{"type": "git", "url": "https://github.com/dlebee/credential-vault"},
		"license":          "Apache-2.0",
		"keywords":         []string{"credentials", "vault", "touch id", "kubernetes", "git", "security"},
		"tools":            tools,
		"server": map[string]any{
			"type":        "binary",
			"entry_point": "server/credential-vault-mcp",
			"mcp_config": map[string]any{
				"command": "${__dirname}/server/credential-vault-mcp",
				"args":    []string{},
			},
		},
		"compatibility": map[string]any{"platforms": []string{"darwin"}},
	}
	mb, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, f := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, mb},
		{"server/credential-vault-mcp", 0o755, []byte(desktopScript(root))},
		{"icon.png", 0o644, mcpbIcon},
	} {
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: fixed}
		h.SetMode(f.mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ClaudeDesktop installs and reads the Claude Desktop extension.
type ClaudeDesktop struct {
	Root string
	// ExtensionsDir is where Claude Desktop unpacks extensions. Empty uses
	// ~/Library/Application Support/Claude/Claude Extensions.
	ExtensionsDir string
	// Open hands the .mcpb to Claude Desktop. Nil runs open -a Claude.
	Open func(ctx context.Context, path string) error
}

func (c ClaudeDesktop) extDir() string {
	if c.ExtensionsDir != "" {
		return c.ExtensionsDir
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "Library", "Application Support", "Claude", "Claude Extensions")
}

// Install writes the extension to <root>/mcp/credential-vault.mcpb and
// opens it in Claude Desktop, which asks the person to install it.
func (c ClaudeDesktop) Install(ctx context.Context) error {
	b, err := BuildDesktopExtension(c.Root)
	if err != nil {
		return err
	}
	dir := filepath.Join(c.Root, "mcp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	path := filepath.Join(dir, "credential-vault.mcpb")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	open := c.Open
	if open == nil {
		open = openInClaude
	}
	return open(ctx, path)
}

// Installed reports whether Claude Desktop has this app's extension: one
// named credential-vault whose script reads this app's data folder.
func (c ClaudeDesktop) Installed() bool {
	ms, _ := filepath.Glob(filepath.Join(c.extDir(), "*", "manifest.json"))
	want := shellWord(c.Root)
	for _, p := range ms {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var m struct {
			Name string `json:"name"`
		}
		if json.Unmarshal(raw, &m) != nil || m.Name != desktopExtName {
			continue
		}
		script, err := os.ReadFile(filepath.Join(filepath.Dir(p), "server", "credential-vault-mcp"))
		if err == nil && strings.Contains(string(script), "${CV_HOME:-"+want+"}") {
			return true
		}
	}
	return false
}

func openInClaude(ctx context.Context, path string) error {
	if _, err := os.Stat("/Applications/Claude.app"); err != nil {
		home, _ := os.UserHomeDir()
		if _, err := os.Stat(filepath.Join(home, "Applications", "Claude.app")); err != nil {
			return errors.New("Claude Desktop is not installed: get it from claude.ai/download")
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "/usr/bin/open", "-a", "Claude", path).CombinedOutput()
	if err != nil {
		return fmt.Errorf("open in Claude: %s", firstLine(strings.TrimSpace(string(out))))
	}
	return nil
}
