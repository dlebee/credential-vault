// cv is the Credential Vault command-line helper. The macOS app writes
// its path to <root>/run/helper. The released Claude Desktop extension
// runs `cv mcp --token-file <root>/mcp/claude-desktop.token`. git runs
// the same binary as gpg.ssh.program with ssh-keygen's arguments. Started
// under the name az it is the az wrapper (az.go).
package main

import (
	"fmt"
	"io"
	"os"
)

const usage = `cv: Credential Vault helper

Usage:
  cv mcp --token-file <path>    MCP over stdio for a paired client
  cv ssh-keygen <args>          run ssh-keygen against an open vault's agent
  cv status                     print the running app's status
  cv shell <vault>              a terminal in an open vault that allows shells (asks you first)

git's gpg.ssh.program is this binary. git execs it with ssh-keygen's
arguments (-Y sign -n git -f <public key> <file>) and no subcommand.

Started as az (<root>/bin/az, a link the app makes), it runs your az with an
open vault's Azure sign-in. CV_VAULT=<name> picks the vault.
`

func main() {
	if isAZ(os.Args[0]) {
		os.Exit(runAZ(os.Args, os.Stderr))
	}
	os.Exit(runIO(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func runIO(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if looksLikeSSHKeygen(args) {
		return runSSHKeygen(args)
	}
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "mcp":
		return runMCP(args[1:], stdin, stdout, stderr)
	case "ssh-keygen":
		return runSSHKeygen(args)
	case "status":
		return runStatus(args[1:], stdout, stderr)
	case "shell":
		return runShell(args[1:], stdin, stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprint(stderr, usage)
		return 2
	}
}
