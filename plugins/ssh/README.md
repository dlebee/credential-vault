# SSH plugin

First-party plugin. Keeps SSH private keys in the vault and signs logins with them for the `ssh`, `git`, `scp`, `sftp` and `rsync` on your computer.

## Layout

```
plugins/ssh/
├── cvplugin.yaml
├── Makefile
├── wasm/        plugin.wasm (Go, wasip1, Extism ABI)
├── agent/       daemon: the keys and the SSH agent
└── dist/        release folder, gitignored
```

## Keys

- **Bring in a key** takes one you have. The app's own prompt takes the text and then its passphrase, and hands both to the daemon; with the 1Password integration on, either can come from an item there, a file or a note included: the plugin on your computer (`plugin.wasm`) never sees them. A paste that lost its line ends is read too. Ed25519, ECDSA and RSA of at least 2048 bits are taken; PuTTY's format, DSA and keys on a security key are not. Your own file stays where it is.
- **Make a key** makes an Ed25519 key in the vault.

Keys are in `CV_DATA_DIR/keys/NAME.json` (0600) on the vault's encrypted disk. The vault never gives a private half out again, so a key made here exists nowhere else.

## Servers

Each server you add gets one key. Type it as you do after `ssh`: a name, an address, a `Host` of your own config, or `*.example.com` for every server under a domain. A server belongs to one vault.

## On the computer

**Use these keys for ssh in Terminal** (off by default, asks for approval) adds one marked line at the top of `~/.ssh/config`. It includes a file of the app's own (`~/.cv/ssh/config`) with a block for each server:

```
Match originalhost "github.com"
	IdentityAgent "/Users/you/.cv/sockets/work/ssh/agent.sock"
	IdentityFile "/Users/you/.cv/ssh/keys/work/laptop"
	IdentitiesOnly yes
	ForwardAgent no
```

- Your own settings for these servers (user, port, jump host) still count.
- Two vaults can have the same server. The open one is used, and of two open ones the top one in **All vaults**. That vault's keys are offered to the server, and no others.
- Every other server is as before, with whatever agent you use for it.
- Locked, a login to one of these servers fails at once. No other agent is asked instead. Capitals make no difference: `ssh GitHub.com` is `github.com`.
- Switching off, removing the plugin or removing the vault takes this vault out, and the line with the last one. `~/.ssh/config` is then again exactly what it was (`core/engine/sshhookup.go`). Taking the line out yourself switches it off. Each approval has an id that the vault keeps too, so putting old files back does not switch it on again.

A program that does not read `~/.ssh/config` can use the agent with the `SSH_AUTH_SOCK=…` line in the tab. It is offered every key of the vault.

On Windows the agent is a named pipe, for your account only, and the app's config is in `~/.ssh/credential-vault-…`. Git for Windows brings an `ssh` of its own that cannot use a named pipe, so git does not use these keys until you set `core.sshCommand` to the `ssh.exe` of Windows. The tab has the command to copy.

## What the agent signs

| Request | Answer |
|---|---|
| list keys | the vault's public keys |
| sign an SSH login (`publickey`, `publickey-hostbound-v00@openssh.com`) with a key of the vault | signed |
| sign anything else: a file, a commit, a certificate | refused |
| an RSA signature with SHA-1 | refused |
| `session-bind@openssh.com` | the server's signature is checked; from then on this connection signs only for that session and that server |
| anything from a server, through agent forwarding | an empty list, no signature |
| add, remove, lock, unlock | refused |
| while the switch is off, or the vault is locked | the connection is closed |

Whether the switch is on is the app's to say. Its record carries a MAC, and the app itself tells the daemon: `plugin.wasm` cannot. Logins and refusals are in the vault's activity log, with the key, the user name and the server key's fingerprint.

Limits:

- If your own config names a private key **file** for one of these servers, ssh may still log in with that file: ssh adds `IdentityFile` lines up.
- Any program running as you can ask the agent for a login while the vault is open and the switch is on.
- `session-bind` comes from OpenSSH 8.9 and later. Without it the agent cannot tell a forwarded request from a login.
- Commits are signed by the Git plugin, not by this one.

## A login of Kevaso Admin

The [Kevaso Admin](../kevaso-admin/README.md#sign-in) plugin of the same vault signs in to a control plane with a key from here. It does not need the switch above, and it never gets the key. After your approval the app grants this daemon one signature (`grantLogin`, `agent/grant.go`). Kevaso Admin's daemon asks for it through the vault's supervisor, with the server's key and the server's signature over the SSH session. The daemon signs only when all of this holds, and uses the grant up either way:

- the grant is there, unused and not older than 2 minutes
- it is the granted server key, and that key signed this very session
- what is to be signed is an SSH login to that session, for the granted user and the granted key

## Where keys come from

`agent/policy.go` decides what is signed and knows keys only through the small `source` interface: their public halves, and signatures. `agent/store.go` is the one source there is.

## Daemon protocol (control)

Newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`. Private keys and passphrases come on the `secret` channel, and only after `prepare`. Every method answers with the status unless said otherwise.

| Method | |
|---|---|
| `status` | `{keys: [{name, kind, made, public, fingerprint}], hosts: [{host, key}]}` |
| `makeKey`, `removeKey` | params `{name}`; removing a key also takes out its servers |
| `addHost`, `removeHost` | params `{host, key}`, `{host}` |
| `prepare` | params `{name}`: the next value on `secret` is this key |
| `brought` | `{need}` after a value came: `passphrase`, `again` (it was wrong) or empty (the key is in) |
| `forget` | no value is waited for any more |
| `macSwitch` | params `{on}`; from the app only |
| `grantLogin` | params `{id, server, user, key}`; the person approved this login. From the app only |
| `dropLogin` | params `{id}`; takes a grant back. From the app only |
| `cv/kevaso-admin/v1/login` | params `{id, server, session, signature, data}`; `{format, blob}`, once for each grant. From Kevaso Admin's daemon, through the vault's supervisor |

The daemon sends `used` with `{event: login or refused, key, user, host, why}`.

## Tests

```
cd plugins/ssh
go test -race -tags fakes ./...
```

`TestEngineFlow` runs the real `ssh`, `git` and `scp` against a real `sshd` on loopback, with a temporary home. `itest/vm` `TestHostSSHThroughVault` does the same through a real vault.
