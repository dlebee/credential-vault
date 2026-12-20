// Package appsock is the unix socket the macOS app listens on so the
// command-line helper can reach a running Credential Vault.
//
// The app listens at <root>/run/app.sock (root is ~/.cv). The directory
// is 0700 and the socket is 0600. Each connection starts with one JSON
// open line, like spec/wire, capped at 4 KiB. A status reply may be up
// to 64 KiB so a 200-vault list fits:
//
//	{"op":"mcp","token":"<pairing token>"}
//	then the connection carries the MCP stdio stream
//
//	{"op":"sshAgentFor","publicKey":"<ssh public key line>"}
//	answered with {"socket":"<absolute path>"} or {"error":"..."}
//
//	{"op":"status"}
//	answered with {"version":"...","vaults":[{"name","state"}]}
//
// The server checks the peer uid and refuses other users.
package appsock
