# cv

Command-line helper for the macOS Credential Vault app. The app writes
this binary's path to `<root>/run/helper`. The helper talks to the app
through `core/appsock` at `<root>/run/app.sock`. Root is `~/.cv`, or
`$CV_HOME` when that is set.

```bash
go vet ./cmd/cv/...
go test -race -count=1 ./cmd/cv/...
go build -o cv ./cmd/cv
```

## Subcommands

`cv mcp --token-file <path>` is what the released Claude Desktop
extension runs (`src/cmd/cv/manifest/desktop-extension.json`, script in
`src/cmd/cv/mcpb.go`):

```
exec "$helper" mcp --token-file "$home/mcp/claude-desktop.token"
```

The helper reads the pairing token from that file (mode 0600 required),
dials the app socket, writes `{"op":"mcp","token":"..."}`, then copies
stdin and stdout to the stream. When the app is not running, every
request, including `initialize`, gets a JSON-RPC error:
`Credential Vault is not running: open Credential Vault, then try again`.
The next message retries the socket.

ssh-keygen mode is git's `gpg.ssh.program`. git execs this binary with
ssh-keygen's arguments and no subcommand:

```
cv -Y sign -n git -f <public key file> <buffer>
cv -Y verify …
cv -Y find-principals …
cv -Y check-novalidate …
```

`cv ssh-keygen <args>` does the same. Sign reads the public key file
(never a private key), asks the app with `sshAgentFor` for the agent
socket of the open vault that holds that key, sets `SSH_AUTH_SOCK`, and
execs `/usr/bin/ssh-keygen` (never a binary from `PATH`) with the same
arguments. Verify modes exec `/usr/bin/ssh-keygen` directly. If no open
vault holds the key, the helper prints `open the vault that holds this
key`.

Started under the name `az` (`<root>/bin/az`, a link the app makes when "Use
this sign-in for az in Terminal" is on), it runs the next `az` on PATH and
never itself: `<root>/bin` leaves PATH first. With an open vault whose
switch is on, az gets that vault's folder and proxy; with none, nothing is
changed; with several, the first in the app's order of the vaults is used.
`CV_VAULT=<name>` picks one. See
`plugins/azure-cli/README.md`.

`cv status` prints the app's status JSON.

The helper never reads keys or tokens other than the pairing token file.
The public key file git writes for `-Y sign` is a public key line.

## Decisions

- Subcommand detection is argv only. A first argument of `-Y` is
  ssh-keygen mode, because git passes no subcommand. `ssh-keygen` as the
  first argument is the CLI form.
- `--vault <name>` after `ssh-keygen` is accepted and ignored. The Git
  plugin's copyLine shows that form; the public key is what picks the
  vault.
- The pairing token is taken only from `--token-file`. There is no
  `CV_MCP_TOKEN` environment fallback.
- MCP copies newline-delimited JSON-RPC the way the previous launcher
  did, so a client that pipelines messages still works. stdin EOF
  half-closes the socket and waits up to 15s for remaining replies.
- Tests that need `ssh-agent` skip when `/usr/bin/ssh-keygen` or
  `/usr/bin/ssh-agent` is missing. The git signing test sets
  `GIT_CONFIG_GLOBAL` to a temp file and never reads the user's git
  config. The Desktop extension test reads the launcher script from
  `src/cmd/cv/mcpb.go` at test time.

## Open issues

- The macOS app still has to write `<root>/run/helper` and implement
  `appsock.Handler`, including `SSHAgentFor` matching a public key to an
  open vault's ssh channel.
- `status` prints JSON. A human table can wait until the app reports
  more fields.
