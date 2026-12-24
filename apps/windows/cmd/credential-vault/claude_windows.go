//go:build windows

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
	"syscall"
	"time"

	"golang.org/x/sys/windows"

	"github.com/dlebee/credential-vault/apps/windows/host"
	"github.com/dlebee/credential-vault/core/mcp"
)

// claude sets up the person's Claude programs, with their own rights.
type claude struct {
	helper string // cv.exe
	home   string
	// run runs a program; tests replace it.
	run func(ctx context.Context, bin string, args ...string) ([]byte, error)
	// open opens a file as a double-click would.
	open func(path string) error
}

func newClaude(helper string) *claude {
	home, _ := os.UserHomeDir()
	return &claude{helper: helper, home: home, run: runProgram, open: shellOpen}
}

func runProgram(ctx context.Context, bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	c := exec.CommandContext(ctx, bin, args...)
	c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	return c.CombinedOutput()
}

func shellOpen(what string) error {
	v, w := windows.StringToUTF16Ptr("open"), windows.StringToUTF16Ptr(what)
	return windows.ShellExecute(0, v, w, nil, nil, windows.SW_SHOWNORMAL)
}

func (c *claude) find() (string, error) {
	for _, p := range []string{filepath.Join(c.home, ".local", "bin", "claude.exe"), filepath.Join(c.home, ".claude", "local", "claude.exe")} {
		if i, err := os.Stat(p); err == nil && i.Mode().IsRegular() {
			return p, nil
		}
	}
	if p, err := exec.LookPath("claude"); err == nil {
		return p, nil
	}
	return "", errors.New("Claude Code's claude command was not found: install Claude Code, or copy the command and run it in PowerShell")
}

// AddCode implements host.Claude.
func (c *claude) AddCode(ctx context.Context, helper, tokenFile string) error {
	if !filepath.IsAbs(helper) || !filepath.IsAbs(tokenFile) {
		return errors.New("this pairing has no code file: unpair it and pair it again")
	}
	bin, err := c.find()
	if err != nil {
		return err
	}
	args := host.ClaudeCodeArgs(helper, tokenFile)
	_, _ = c.run(ctx, bin, "mcp", "remove", "--scope", "user", args[4]) // there may be none
	if out, err := c.run(ctx, bin, args...); err != nil {
		msg, _, _ := strings.Cut(strings.TrimSpace(string(out)), "\n")
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("claude mcp add: %s", msg)
	}
	return nil
}

// CodeInstalled implements host.Claude.
func (c *claude) CodeInstalled(helper, tokenFile string) bool {
	raw, err := os.ReadFile(filepath.Join(c.home, ".claude.json"))
	if err != nil {
		return false
	}
	var doc struct {
		MCPServers map[string]struct {
			Command string   `json:"command"`
			Args    []string `json:"args"`
		} `json:"mcpServers"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return false
	}
	args := host.ClaudeCodeArgs(helper, tokenFile)
	s, ok := doc.MCPServers[args[4]]
	return ok && s.Command == helper && strings.Join(s.Args, "\x00") == strings.Join(args[7:], "\x00")
}

//go:embed mcpb-icon.png
var mcpbIcon []byte

const (
	desktopExtName    = "credential-vault"
	desktopExtVersion = "0.1.0"
)

const mcpbLong = `credential-vault keeps your cloud, Kubernetes and git credentials in **locked vaults** on this PC. Each vault is a small Linux VM whose disk only opens with Windows Hello or your security key.

With this extension, Claude can list your vaults and what each one reaches, ask you to unlock one with a short reason, and lock a vault when it's done.

Claude never sees a credential, token or command output.

Needs the Credential Vault app running, with MCP turned on in Settings, MCP.`

// extension is the Claude Desktop extension. It holds no secret: cv.exe reads
// the "Claude Desktop" pairing's code file.
func extension(helper string) ([]byte, error) {
	var tools []map[string]string
	for _, t := range mcp.Tools {
		d := t.Desc
		if i := strings.Index(d, ". "); i > 0 {
			d = d[:i+1]
		}
		tools = append(tools, map[string]string{"name": t.Name, "description": d})
	}
	const repo = "https://github.com/dlebee/credential-vault"
	mb, err := json.MarshalIndent(map[string]any{
		"manifest_version": "0.3", "name": desktopExtName, "display_name": "credential-vault", "version": desktopExtVersion,
		"description":      "See your locked credential vaults and ask to unlock one, always with your approval on this PC.",
		"long_description": mcpbLong, "author": map[string]any{"name": "credential-vault", "url": repo}, "icon": "icon.png",
		"homepage": repo, "repository": map[string]any{"type": "git", "url": repo}, "license": "Apache-2.0",
		"keywords": []string{"credentials", "vault", "windows hello", "kubernetes", "git", "security"}, "tools": tools,
		"server": map[string]any{"type": "binary", "entry_point": "server/README.txt",
			"mcp_config": map[string]any{"command": helper, "args": []string{"mcp", "--desktop"}}},
		"compatibility": map[string]any{"platforms": []string{"win32"}},
	}, "", "  ")
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, f := range []struct {
		name string
		data []byte
	}{{"manifest.json", mb}, {"server/README.txt", []byte("This extension runs " + helper + "\r\n")}, {"icon.png", mcpbIcon}} {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.name, Method: zip.Deflate, Modified: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)})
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

// InstallDesktop implements host.Claude: Claude Desktop opens .mcpb files and
// asks the person itself.
func (c *claude) InstallDesktop(context.Context) error {
	b, err := extension(c.helper)
	if err != nil {
		return err
	}
	// In Downloads, not AppData: Claude Desktop is a Store app, and Windows
	// shows those an AppData of their own.
	dir := filepath.Join(c.home, "Downloads")
	if p, err := windows.KnownFolderPath(windows.FOLDERID_Downloads, 0); err == nil && c.home == realHome() {
		dir = p
	}
	path := filepath.Join(dir, "credential-vault.mcpb")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		return err
	}
	if err := c.open(path); err != nil {
		return fmt.Errorf("Claude Desktop did not open %s: install Claude Desktop from claude.ai/download, then open that file (%w)", path, err)
	}
	return nil
}

func realHome() string { h, _ := os.UserHomeDir(); return h }

// DesktopInstalled implements host.Claude.
func (c *claude) DesktopInstalled() bool {
	var found []string
	for _, p := range []string{
		filepath.Join(c.home, "AppData", "Roaming", "Claude", "Claude Extensions", "*", "manifest.json"),
		filepath.Join(c.home, "AppData", "Local", "Packages", "Claude_*", "LocalCache", "Roaming", "Claude", "Claude Extensions", "*", "manifest.json"),
	} {
		m, _ := filepath.Glob(p)
		found = append(found, m...)
	}
	for _, p := range found {
		raw, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		var m struct {
			Name   string `json:"name"`
			Server struct {
				Config struct {
					Command string `json:"command"`
				} `json:"mcp_config"`
			} `json:"server"`
		}
		if json.Unmarshal(raw, &m) == nil && m.Name == desktopExtName && strings.EqualFold(m.Server.Config.Command, c.helper) {
			return true
		}
	}
	return false
}
