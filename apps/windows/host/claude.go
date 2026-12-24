//go:build windows

package host

import "strings"

// claudeCodeServer is the MCP server's name in Claude Code.
const claudeCodeServer = "credential-vault"

// ClaudeCodeArgs is what follows "claude" to add a pairing.
func ClaudeCodeArgs(helper, tokenFile string) []string {
	return []string{"mcp", "add", "--scope", "user", claudeCodeServer, "--", helper, "mcp", "--token-file", tokenFile}
}

// ClaudeCodeCommand is the same as a line for PowerShell.
func ClaudeCodeCommand(helper, tokenFile string) string {
	parts := []string{"claude"}
	for _, a := range ClaudeCodeArgs(helper, tokenFile) {
		if a == "--" || strings.ContainsAny(a, " '\"`$&|;<>(){}@,#") {
			a = "'" + strings.ReplaceAll(a, "'", "''") + "'"
		}
		parts = append(parts, a)
	}
	return strings.Join(parts, " ")
}
