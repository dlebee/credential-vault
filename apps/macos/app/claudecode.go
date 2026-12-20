package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// ClaudeCodeServer is the name the app gives its MCP server in Claude Code.
const ClaudeCodeServer = "credential-vault"

// ClaudeCode adds the app's MCP server to Claude Code with the claude CLI.
// The entry runs this app's helper with a pairing's code file, so the code
// itself is never written into Claude Code's settings or a transcript.
type ClaudeCode struct {
	// Find locates the claude CLI. Nil searches PATH and the usual install
	// folders (a Mac app starts with a short PATH).
	Find func() (string, error)
	// Run runs claude. Nil uses exec with a timeout.
	Run func(ctx context.Context, bin string, args []string) ([]byte, error)
}

// Add points Claude Code's user-scope credential-vault server at helper
// with tokenFile, replacing an earlier user-scope entry of that name.
func (c ClaudeCode) Add(ctx context.Context, helper, tokenFile string) error {
	if helper == "" || !filepath.IsAbs(helper) {
		return errors.New("the app's helper is unknown: restart Credential Vault")
	}
	if tokenFile == "" || !filepath.IsAbs(tokenFile) {
		return errors.New("this pairing has no code file: unpair it and pair it again")
	}
	find, run := c.Find, c.Run
	if find == nil {
		find = findClaude
	}
	if run == nil {
		run = runClaude
	}
	bin, err := find()
	if err != nil {
		return err
	}
	// Ignore the answer: there may be no earlier entry.
	_, _ = run(ctx, bin, []string{"mcp", "remove", "--scope", "user", ClaudeCodeServer})
	if out, err := run(ctx, bin, ClaudeCodeArgs(helper, tokenFile)); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		return fmt.Errorf("claude mcp add: %s", firstLine(msg))
	}
	return nil
}

// ClaudeCodeArgs is the claude command line that adds the server.
func ClaudeCodeArgs(helper, tokenFile string) []string {
	return []string{"mcp", "add", "--scope", "user", ClaudeCodeServer, "--", helper, "mcp", "--token-file", tokenFile}
}

// ClaudeCodeCommand is the same command for a person to paste in Terminal.
func ClaudeCodeCommand(helper, tokenFile string) string {
	parts := []string{"claude"}
	for _, a := range ClaudeCodeArgs(helper, tokenFile) {
		parts = append(parts, shellWord(a))
	}
	return strings.Join(parts, " ")
}

func shellWord(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t'\"\\$`!*?[]{}()<>|&;#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func claudePath() string {
	home, _ := os.UserHomeDir()
	dirs := []string{
		filepath.Join(home, ".local", "bin"),
		filepath.Join(home, ".claude", "local"),
		"/opt/homebrew/bin",
		"/usr/local/bin",
		filepath.Join(home, ".npm-global", "bin"),
		filepath.Join(home, ".bun", "bin"),
		"/usr/bin", "/bin",
	}
	if p := os.Getenv("PATH"); p != "" {
		dirs = append(strings.Split(p, ":"), dirs...)
	}
	return strings.Join(dirs, ":")
}

func findClaude() (string, error) {
	for _, dir := range strings.Split(claudePath(), ":") {
		if dir == "" {
			continue
		}
		p := filepath.Join(dir, "claude")
		if info, err := os.Stat(p); err == nil && !info.IsDir() && info.Mode()&0o111 != 0 {
			return p, nil
		}
	}
	return "", errors.New("Claude Code's claude command was not found: install Claude Code, or copy the command and run it in Terminal")
}

func runClaude(ctx context.Context, bin string, args []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), "PATH="+claudePath())
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	return out.Bytes(), err
}

// claudeAdder is ClaudeCode bound to this app's helper, for the bridge.
type claudeAdder struct {
	helper string
	cc     ClaudeCode
}

func (a claudeAdder) Add(ctx context.Context, tokenFile string) error {
	return a.cc.Add(ctx, a.helper, tokenFile)
}

func (a claudeAdder) Installed(tokenFile string) bool {
	home, err := os.UserHomeDir()
	if err != nil {
		return false
	}
	return claudeCodeHas(filepath.Join(home, ".claude.json"), a.helper, tokenFile)
}

// claudeCodeHas reads Claude Code's user settings: is its user-scope
// credential-vault server this helper with this code file?
func claudeCodeHas(settings, helper, tokenFile string) bool {
	raw, err := os.ReadFile(settings)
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
	s, ok := doc.MCPServers[ClaudeCodeServer]
	if !ok || s.Command != helper {
		return false
	}
	return strings.Join(s.Args, "\x00") == strings.Join([]string{"mcp", "--token-file", tokenFile}, "\x00")
}

// claudeCodeHooks returns the bridge's Claude Code adder and command, or
// nils when the helper is unknown (tests without a bundle).
func claudeCodeHooks(helper string) (claudeAdder, func(string) string, bool) {
	if helper == "" || !filepath.IsAbs(helper) {
		return claudeAdder{}, nil, false
	}
	return claudeAdder{helper: helper}, func(tokenFile string) string { return ClaudeCodeCommand(helper, tokenFile) }, true
}
