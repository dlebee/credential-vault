package main

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
)

// Add to Claude Code replaces the user-scope entry and points it at the
// helper with the pairing's code file. The code never appears.
func TestClaudeCodeAdd(t *testing.T) {
	var calls [][]string
	cc := ClaudeCode{
		Find: func() (string, error) { return "/Users/someone/.local/bin/claude", nil },
		Run: func(_ context.Context, bin string, args []string) ([]byte, error) {
			calls = append(calls, append([]string{bin}, args...))
			if args[1] == "remove" {
				return []byte("No user-scoped MCP server found"), errors.New("exit 1")
			}
			return []byte("Added stdio MCP server credential-vault"), nil
		},
	}
	helper := "/Applications/Credential Vault.app/Contents/MacOS/cv"
	file := "/Users/someone/.cv/mcp/claude-code.token"
	if err := cc.Add(context.Background(), helper, file); err != nil {
		t.Fatal(err)
	}
	if len(calls) != 2 {
		t.Fatalf("calls %v", calls)
	}
	if got := strings.Join(calls[0][1:], " "); got != "mcp remove --scope user credential-vault" {
		t.Fatalf("remove %q", got)
	}
	want := []string{"mcp", "add", "--scope", "user", "credential-vault", "--", helper, "mcp", "--token-file", file}
	if strings.Join(calls[1][1:], "\x00") != strings.Join(want, "\x00") {
		t.Fatalf("add %q", calls[1][1:])
	}
	if cmd := ClaudeCodeCommand(helper, file); cmd != "claude mcp add --scope user credential-vault -- '/Applications/Credential Vault.app/Contents/MacOS/cv' mcp --token-file /Users/someone/.cv/mcp/claude-code.token" {
		t.Fatalf("command %q", cmd)
	}
}

func TestClaudeCodeAddErrors(t *testing.T) {
	missing := ClaudeCode{Find: func() (string, error) { return "", errors.New("Claude Code's claude command was not found") }}
	if err := missing.Add(context.Background(), "/a/cv", "/r/mcp/x.token"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("missing claude: %v", err)
	}
	failing := ClaudeCode{
		Find: func() (string, error) { return "/bin/claude", nil },
		Run: func(_ context.Context, _ string, args []string) ([]byte, error) {
			if args[1] == "add" {
				return []byte("MCP server credential-vault already exists in local config\nmore"), errors.New("exit 1")
			}
			return nil, nil
		},
	}
	if err := failing.Add(context.Background(), "/a/cv", "/r/mcp/x.token"); err == nil || err.Error() != "claude mcp add: MCP server credential-vault already exists in local config" {
		t.Fatalf("add failure: %v", err)
	}
	if err := failing.Add(context.Background(), "cv", "/r/mcp/x.token"); err == nil {
		t.Fatal("relative helper accepted")
	}
}

func TestClaudeCodeHas(t *testing.T) {
	dir := t.TempDir()
	settings := dir + "/claude.json"
	write := func(s string) {
		if err := os.WriteFile(settings, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"mcpServers":{"credential-vault":{"type":"stdio","command":"/A/cv","args":["mcp","--token-file","/r/mcp/claude-code.token"]}}}`)
	if !claudeCodeHas(settings, "/A/cv", "/r/mcp/claude-code.token") {
		t.Fatal("not found")
	}
	if claudeCodeHas(settings, "/A/cv", "/r/mcp/cursor.token") || claudeCodeHas(settings, "/B/cv", "/r/mcp/claude-code.token") {
		t.Fatal("matched another pairing or helper")
	}
	write(`{"projects":{}}`)
	if claudeCodeHas(settings, "/A/cv", "/r/mcp/claude-code.token") {
		t.Fatal("found with no server")
	}
}
