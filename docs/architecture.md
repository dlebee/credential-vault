# Architecture

## Pieces

```
 macOS host                                   vault VM (Linux, own kernel)
┌──────────────────────────────┐   vsock    ┌──────────────────────────────┐
│ cv daemon (signed, Go)       │◄──────────►│ cv-agent                     │
│  - Touch ID / Secure Enclave │            │  - unlocks LUKS disk at boot │
│  - boots VMs (VZ framework)  │            │  - checks signed approvals   │
│  - unlock windows, TTLs      │            │  - runs provider plugins     │
│  - 127.0.0.1 listeners       │            │  - holds the real credentials│
└──────▲───────────────▲───────┘            └──────────────────────────────┘
       │               │
   cv CLI         cv-mcp (MCP server for AI agents)
```

Everything is Go except a small Swift/Objective-C piece for the Secure Enclave and Touch ID (see [../src/README.md](../src/README.md)). `cv` and the runner ship as one signed binary. The runner lives in `cv daemon`, which `launchd` starts.

- **cv-runner** (`src/runner`): boots vaults on Apple's Virtualization.framework. It's the only thing that talks to a vault. It has no console, no ssh, no shared folders and no host-side sockets for the VM. It's signed with a Developer ID, uses the hardened runtime and library validation, and is installed root-owned.
- **cv-agent** (`src/guest`): runs inside the vault. An initramfs hook receives the disk key over vsock. After boot, the agent serves requests from the runner and loads the provider plugins.
- **cv** (`src/cli`): the user's command line. It talks to the runner.
- **cv-mcp** (`src/mcp`): an MCP server with tools such as `list_vaults`, `request_unlock(vault, reason, duration)` and `run(vault, command)`. It returns output only, never secrets.
- **Providers** (`src/providers/*`): one plugin per kind of credential. Each provider has a guest part (holds and uses the credential) and an optional host part (the stand-in the user's tools see).

## Keys and unlock

1. On `cv create`, the runner makes a random 32-byte disk key and formats the guest disk as LUKS2. It wraps the key (ECIES) to a new Secure Enclave P-256 key created with `[.privateKeyUsage, .biometryCurrentSet]`. The key can't be exported and has no passcode fallback. The host stores only the Secure Enclave handle and the wrapped key.
2. On `cv unlock`, the runner shows Touch ID with the vault's name and the reason, and unwraps the key in memory. It derives `disk_key = HKDF(unwrapped, sha256(kernel ‖ initrd))`, so a tampered boot image gets a wrong key. It boots the VM, sends the key over vsock to the initramfs (`cryptsetup open --key-file=-`), and zeroes its copy. The key never appears in argv, env, logs or files.
3. VM save/restore is never used, because it would write guest RAM, key included, to disk.
4. When the window ends, the runner closes listeners, cuts open streams and shuts the VM down.

## Step-up approvals

Inside a read window, sensitive requests need a fresh touch. Each vault's policy says which ones, for example writes, `exec`/`attach`/`port-forward` and reading secrets. The steps:

1. The agent sends a nonce and a short summary of the request.
2. The runner shows Touch ID with that summary and signs `(nonce, summary)` with a second Secure Enclave key (biometry, no caching).
3. The agent checks the signature against the public key stored on the encrypted disk.

Host root can't forge an approval without a finger, and a nonce can't be replayed.

## Per-vault limits

Each vault has its own Secure Enclave keys, disk and window. A stopped vault costs only disk space. A running one costs a few hundred MB to 2 GB of RAM, depending on what it holds.

## Pairing AI agents (MCP)

An agent can't just connect to `cv-mcp` and start asking for unlocks. It has to **pair** first:

1. The agent's MCP client asks to pair, giving its name.
2. `cv` shows a Touch ID prompt: "Pair agent *<name>* with vaults: dev, prod?". You pick the vaults and approve.
3. The agent gets its own token, scoped to those vaults and stored by its MCP client. Every later unlock or run is tagged with the agent's name, and that name appears in the Touch ID prompt.
4. `cv agents list` / `cv agents revoke <name>` show and remove pairings.

A paired agent can still only *ask*. Each unlock and each step-up request still needs your finger.

## Protected shell

`cv shell <vault>` always asks for a **fresh** Touch ID, even inside an open window, then opens a shell inside the vault. It's how you sign in the first time (`az login --use-device-code`) and fix things by hand. The shell times out on its own, and every command typed in it goes to the audit log. Agents can't open one.

## Audit log

Every unlock, lock, step-up, command, refusal, shell session and pairing is written to an append-only log **outside** the vault (`~/.cv/audit.log`), so it can be read while everything is locked. Each entry carries the SHA-256 of the one before, so an edited or deleted entry breaks the chain. `cv audit verify` checks it. Entries name who asked: you, a paired agent, or a terminal.

## Network

A vault has no direct network. All traffic leaves through one egress proxy run by `cv daemon`, which:

- allows only the hosts on the vault's allowlist (for example Azure sign-in, Azure Resource Manager, and your cluster API servers), so even a compromised vault can't send secrets elsewhere;
- logs each connection: destination, time, bytes, and the command that caused it.

It logs connection details, not content. Logging content would mean intercepting TLS, and the log would then be full of tokens.

## Plugin tools: downloaded on the Mac, installed per vault

The vault's base image (`images/base`, about 175 MB) holds only what the agent and git need: Azure Linux 3 with bash, coreutils, e2fsprogs, sed, findutils, tar/gzip/unzip, libarchive (`bsdtar`), curl, CA roots and git (which brings python3 and perl). No `az`, `kubectl`, `kubelogin`, `gh`, `doctl` or `linode-cli`. **A new vault starts empty:** no tools and no network rules.

Adding a plugin from the vault's **+** tab (lab e14, decided 2026-12-18):

1. **One Touch ID.** The prompt names the plugin, its pinned version and download size, and the hosts the vault may reach afterwards.
2. **The engine downloads on the Mac.** The pins (URL, SHA-256, exact size, how to unpack, the tool's check command) are in `src/cmd/cv/manifest/plugins.json`, compiled into the engine binary. Each file is fetched with Go's `net/http` (TLS verified, https-only redirects, capped at the pinned size) into a temporary folder under `~/.cv/downloads`, and its SHA-256 is checked. A mismatch stops the install before anything reaches the vault. The folder is removed afterwards and at every engine start.
3. **Streamed into the vault** over the admin port (vsock 1028, op `install`: a JSON header, then the files). The vault never gets a download host in its rules.
4. **The vault checks the SHA-256 again**, unpacks into `/root/.cv/tools/<plugin>/.staging-<version>/` on the encrypted disk (tar.gz, zip, a relocatable RPM through `bsdtar`, or hashed wheels into an offline venv with `pip --no-index --require-hashes`), and runs the tool's check. Only then does it move the folder to `/root/.cv/tools/<plugin>/<version>/`, switch the `current` symlink atomically, and write shims in `/root/.cv/bin` (first on the agent's PATH and the shell's). The previous version is kept for rollback; older ones are deleted.
5. **Then the plugin's network rules turn on** (`vault.json` providers).

| Plugin | Pinned tools | Download | Unpacked |
|---|---|---|---|
| Kubernetes | kubectl 1.38.0 | 54 MB | binary |
| Azure CLI | Microsoft's az 2.94.1 RPM for Azure Linux 3, kubelogin 0.2.22 | 53 + 21 MB | RPM via bsdtar (uses the base's Python 3.12), zip |
| GitHub CLI | gh 2.108.0 | 13 MB | tar.gz |
| DigitalOcean | doctl 2.19.0 | 22 MB | tar.gz |
| Linode | linode-cli 5.71.0, 20 wheels with locked hashes | 4 MB | offline venv |
| Git | none: git is in the base | | |

**Update** installs the newly pinned version the same way. If the new version doesn't run (before or after the switch), the vault keeps or switches back to the old one. **Remove** (Touch ID) deletes `/root/.cv/tools/<plugin>`, its shims and its sign-in (`~/.azure`, `~/.config/gh`, `~/.config/doctl`, `~/.config/linode-cli`; for Kubernetes `~/.kube` only when you confirm, which also drops the clusters' approved addresses), then the plugin and its rules. **Staging folders** left by a cut-off install are deleted at every unlock (boot) and before every install.

**Vaults from before** still list their plugins, but the new base has no tools. On unlock, `plugins` finds a plugin with no `current` version, and its tab shows **Reinstall needed** with one button (Touch ID, then the same install). Nothing downloads without a touch.

Every step is audited: `vault.plugin` entries for install, update and remove (version, files with SHA-256 prefixes, result, duration; sign-in paths deleted), and `vault.settings` for the rules.

## Git over HTTPS

Besides SSH keys, the Git plugin can carry git's HTTPS traffic (lab e13):

```
git (Mac) ──http──► 127.0.0.1:<port> (engine, per vault) ──vsock 1029──► vault git proxy ──https──► github.com
   X-CV-Token: cv_<local>         checks + strips it                       adds Basic x-access-token:<token>
```

- **In the vault** (`src/core/gitproxy`): only smart-HTTP and Git LFS paths (`info/refs?service=…`, `git-upload-pack`, `git-receive-pack`, `info/lfs/…`), no dumb HTTP, no `..`, only hosts set up for the vault. A per-host **push switch**. An upstream **401 becomes a 403** with a text message, so git never asks a credential helper or the Keychain. One shared HTTP transport (one per request leaked a vsock slot per request). Same-host LFS hrefs are rewritten back to the Mac listener without their per-action `Authorization`. Every request is audited (method, kind, repo, status, bytes, duration; denials with their reason).
- **The token** is read inside the vault for each request: from GitHub CLI's sign-in in the same vault (`gh auth token`, run by the agent, never by the engine), or from a token saved in the vault shell with `cv-git-token <host>` (hidden prompt, `~/.cv/git/tokens/<host>` on the encrypted disk). It never reaches the Mac.
- **On the Mac**, the engine keeps a plain-HTTP listener on `127.0.0.1` per vault (stable port) that needs a random local token (`~/.cv/vaults/<v>/git.token`) in `X-CV-Token`, compared in constant time and stripped. Locked: 503 with a one-line message.
- **Scope**, chosen in the Git tab. The app shows the exact one-line `git config --global --add …` include to paste; it never edits `~/.gitconfig` itself:
  - *global while unlocked:* include `~/.cv/git/active.gitconfig`. The engine fills it with `https://<host>/` rules on unlock, and empties it on lock (before the VM stops), at the end of the window and at engine start, so locked falls back to your own git login;
  - *a folder:* `includeIf "gitdir:<folder>/"` of `~/.cv/git/<vault>.gitconfig`;
  - *an alias:* include `~/.cv/git/<vault>-alias.gitconfig`, then use `vault-github:owner/repo`. Alias rules never go in the active file: without a rule, git would read `vault-github:` as an SSH host.
- Adding a host, turning pushing on or adding a scope asks for Touch ID; each host joins the vault's rules as `<host>:443`.
