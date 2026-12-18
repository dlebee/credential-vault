package main

// Add to Claude Desktop: a Desktop Extension (.mcpb, a zip with a
// manifest.json). It holds no secret, so it is the same file for everyone:
// a claude-desktop-extension/v<version> release builds it with
// `credential-vault mcpb-build` and signs it with the Developer ID key, and
// the app downloads the pinned release (manifest/desktop-extension.json),
// checks its SHA-256 and opens it in Claude. Its script runs this app's
// launcher as the "Claude Desktop" pairing, whose code the app keeps in
// ~/.cv/mcp/claude-desktop.token. Until a release is pinned, the app builds
// an unsigned copy itself. Settings compares the version Claude has
// installed with the one this app installs and offers to update it.

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dlebee/credential-vault/src/core/vault"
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

//go:embed manifest/desktop-extension.json
var desktopPinJSON []byte

// desktopPin is the released extension the app installs.
type desktopPin struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Size    int64  `json:"size"`
}

func loadDesktopPin() desktopPin {
	var p desktopPin
	json.Unmarshal(desktopPinJSON, &p)
	return p
}

// desktopPairName is the pairing the extension connects as. Its code lives
// in ~/.cv/mcp/claude-desktop.token, which the extension's script reads, so
// the extension itself holds no secret and can be built and signed once.
const desktopPairName = "Claude Desktop"

// mcpbScript runs this app's launcher. The engine writes its own path to
// ~/.cv/run/helper when it starts, so the script finds the app wherever it is.
const mcpbScript = `#!/bin/sh
# credential-vault's MCP server for Claude Desktop (pairing "Claude Desktop").
home="${CV_HOME:-$HOME/.cv}"
helper="$(cat "$home/run/helper" 2>/dev/null)"
if [ ! -x "$helper" ]; then
  echo "credential-vault: open the credential-vault app, then restart Claude" >&2
  exit 1
fi
exec "$helper" mcp --token-file "$home/mcp/claude-desktop.token"
`

// buildStaticMCPB is the extension: the same bytes for everyone, so a
// release can sign it.
func buildStaticMCPB(version string) ([]byte, error) {
	manifest := map[string]any{
		"manifest_version": "0.3",
		"name":             "credential-vault",
		"display_name":     "credential-vault",
		"version":          version,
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
			},
		},
		"compatibility": map[string]any{"platforms": []string{"darwin"}},
	}
	mb, _ := json.MarshalIndent(manifest, "", "  ")
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fixed := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC) // same input, same bytes
	add := func(name string, mode os.FileMode, data []byte) error {
		h := &zip.FileHeader{Name: name, Method: zip.Deflate, Modified: fixed}
		h.SetMode(mode)
		w, err := zw.CreateHeader(h)
		if err != nil {
			return err
		}
		_, err = w.Write(data)
		return err
	}
	for _, f := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{{"manifest.json", 0o644, mb}, {"server/credential-vault-mcp", 0o755, []byte(mcpbScript)}, {"icon.png", 0o644, mcpbIcon}} {
		if err := add(f.name, f.mode, f.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// writeHelperPointer tells the extension's script where this app is.
func writeHelperPointer() {
	dir := filepath.Join(vault.Home(), "run")
	if os.MkdirAll(dir, 0o700) == nil {
		os.WriteFile(filepath.Join(dir, "helper"), []byte(helperPath()+"\n"), 0o600)
	}
}

// ensureDesktopPair makes the Claude Desktop pairing (no Touch ID, like
// every pairing) unless it exists with its code file intact.
func (e *engine) ensureDesktopPair(ctx context.Context) (mcpPair, error) {
	for _, p := range loadPairs() {
		if p.Name != desktopPairName {
			continue
		}
		if _, err := showPairing(p.ID); err == nil {
			return p, nil
		}
		e.revokePair(p.ID) // its code file is gone or changed: make it again
	}
	r, err := e.pairClient(ctx, desktopPairName)
	if err != nil {
		return mcpPair{}, err
	}
	p, _ := pairByID(r.Pair.ID)
	return p, nil
}

// desktopExtension makes sure the pairing exists and returns the extension
// file to open in Claude: the pinned release, downloaded and checked, or,
// with no release pinned, an unsigned copy built here.
func (e *engine) desktopExtension(ctx context.Context) (string, error) {
	if _, err := e.ensureDesktopPair(ctx); err != nil {
		return "", err
	}
	if err := os.MkdirAll(mcpDir(), 0o700); err != nil {
		return "", err
	}
	pin := loadDesktopPin()
	if pin.URL == "" {
		b, err := buildStaticMCPB(appVersion())
		if err != nil {
			return "", err
		}
		path := filepath.Join(mcpDir(), "credential-vault-local.mcpb")
		return path, os.WriteFile(path, b, 0o600)
	}
	path := filepath.Join(mcpDir(), "credential-vault-"+pin.Version+".mcpb")
	if b, err := os.ReadFile(path); err == nil && fmt.Sprintf("%x", sha256.Sum256(b)) == pin.SHA256 {
		return path, nil
	}
	tmp, err := download(ctx, artifact{URL: pin.URL, SHA256: pin.SHA256, Size: pin.Size}, mcpDir())
	if err != nil {
		return "", err
	}
	os.Chmod(tmp, 0o600)
	return path, os.Rename(tmp, path)
}

// desktopVersion is the extension version this app installs.
func desktopVersion() string {
	if v := loadDesktopPin().Version; v != "" {
		return v
	}
	return appVersion()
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
	d := desktopExt{Current: desktopVersion()}
	for _, p := range loadPairs() {
		if p.Name == desktopPairName {
			d.Pair = p.ID
		}
	}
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
		if p, ok := pairFor(m.Server.MCPConfig.Env["CV_MCP_TOKEN"]); ok { // an older, per-pairing build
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

// runMCPBBuild is `credential-vault mcpb-build --version V --out FILE`.
func runMCPBBuild(args []string) int {
	var version, out string
	for i := 0; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--version":
			version = args[i+1]
		case "--out":
			out = args[i+1]
		}
	}
	if version == "" || out == "" {
		fmt.Fprintln(os.Stderr, "usage: credential-vault mcpb-build --version <version> --out <file.mcpb>")
		return 2
	}
	b, err := buildStaticMCPB(version)
	if err == nil {
		err = os.WriteFile(out, b, 0o644)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "mcpb-build:", err)
		return 1
	}
	return 0
}
