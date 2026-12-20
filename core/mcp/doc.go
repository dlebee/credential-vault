// Package mcp is the MCP server AI apps use to see vaults and ask to
// unlock one. Claude Code, Claude Desktop and Cursor start the helper as
// `mcp --token-file <path>`. The helper speaks JSON-RPC 2.0 over stdio.
// Tools never return credentials, tokens or command output.
//
// The released Claude Desktop extension is not rewritten. It still reads
// the helper path from <root>/run/helper and the pairing code from
// <root>/mcp/claude-desktop.token. Tool names and input schemas match the
// previous server.
package mcp
