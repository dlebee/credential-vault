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
   cv CLI         credential-vault mcp (stdio launcher for AI apps) ──► ~/.cv/run/mcp.sock
```

Everything is Go except a small Swift/Objective-C piece for the Secure Enclave and Touch ID (see [../src/README.md](../src/README.md)). `cv` and the runner ship as one signed binary. The runner lives in `cv daemon`, which `launchd` starts.

- **cv-runner** (`src/runner`): boots vaults on Apple's Virtualization.framework. It's the only thing that talks to a vault. It has no console, no ssh, no shared folders and no host-side sockets for the VM. It's signed with a Developer ID, uses the hardened runtime and library validation, and is installed root-owned.
- **cv-agent** (`src/guest`): runs inside the vault. An initramfs hook receives the disk key over vsock. After boot, the agent serves requests from the runner and loads the provider plugins.
- **cv** (`src/cli`): the user's command line. It talks to the runner.
- **MCP server** (`src/cmd/cv/mcp*.go`, see [mcp.md](mcp.md)): served by the engine on `~/.cv/run/mcp.sock`. An AI app starts `credential-vault mcp --token-file …`, the engine's own binary, which relays MCP over stdio to the socket. Tools: `list_vaults`, `describe_vault`, `get_vault_activity`, `whoami`, `unlock_vault(vault, reason, minutes?)` and `lock_vault`. They never return secrets, tokens or command output, and there is no `run` tool.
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

## Pairing AI apps (MCP)

MCP is off until you turn it on in **Settings → MCP**; only then does the engine listen, on `http://127.0.0.1:7412/mcp` and on `~/.cv/run/mcp.sock`. An app can't just connect: **you** pair it first (details in [mcp.md](mcp.md)):

1. **Add pairing…**: you type its name, such as "Claude Code". The name must be unique ASCII, 32 characters or fewer, and not reserved.
2. The engine makes a random code, writes it to `~/.cv/mcp/claude-code.token` (0600) and keeps only its SHA-256 in `~/.cv/mcp/pairs.json`. The sheet shows the `claude mcp add --transport http … --header "Authorization: Bearer …"` command, and the URL and header for other apps; **Show code** brings them back. No Touch ID: a pairing can only ask.
3. Every message on the socket is checked against the pairing again: unpaired or switched off, it stops at once.

The client's name in every prompt and audit entry comes from its pairing, never from the request: "unlock vault “dev” for 10 minutes because Claude Code asked: “…”". A paired app can still only *ask*. Each unlock still needs your finger, and runs the app's own unlock code (`unlockLocked`).

## Protected shell

`cv shell <vault>` always asks for a **fresh** Touch ID, even inside an open window, then opens a shell inside the vault. It's how you sign in the first time (`az login --use-device-code`) and fix things by hand. The shell times out on its own, and every command typed in it goes to the audit log. Agents can't open one.

## gh in Terminal (streamed CLIs)

Turned on in the GitHub CLI tab ("gh in Terminal"; lab e19). The app links the engine binary as `~/.cv/bin/gh` and adds one marked line to `~/.zshrc` (and `~/.bash_profile` if it exists) that puts `~/.cv/bin` first on PATH. Check/Fix/Turn off manage only that line and that link, like the `~/.gitconfig` include lines.

- **The shim** (`ghshim.go`) sends `gh`'s arguments to the engine's `~/.cv/run/exec.sock` (0600). It sends only display variables: never `GH_TOKEN`, `PAGER`, `GH_HOST` or the like. With a terminal it puts it in raw mode and passes window sizes on; without one it passes Ctrl-C on as a signal. It exits with gh's exit code. If the app isn't running, or no vault has the GitHub CLI, it runs the Mac's own `gh`.
- **The engine** (`stream.go`) picks the vault: `CV_VAULT=<name>`, else a vault whose git folders cover the current folder, else the one open vault with the GitHub CLI. Two open vaults with no rule are refused, naming both. A locked vault is refused. Then:
  - It refuses commands that would print the token on the Mac (`gh auth token`, `auth status --show-token`, `auth git-credential`, `config get oauth_token`) and ones that wrap any code (`alias set|import`, `extension …`).
  - It asks a **fresh Touch ID** for `gh auth login|logout|refresh|switch`. Inside the unlock window, other commands need none, like kubectl and git.
  - It audits `vault.exec` with the command line, hiding `secret set --body` values and token-shaped words. It never logs stdin or output.
  - It relays the vault's **exec service** (vsock 1030), replacing GitHub tokens in the output with `[token hidden by credential-vault]`.
- **In the vault** (`exec.go`), only a declared plugin's tool runs, by its fixed name, with no shell and no `env`. It gets a PTY when the Mac has a terminal, pipes otherwise. The vault sets the environment. `GH_BROWSER` is the agent as `cv-open-url`, which hands `https://github.com/…` URLs to the Mac to open (other URLs are dropped and audited). If the Mac side goes away, gh is hung up.

## Audit log

Every unlock, lock, step-up, command, refusal, shell session and pairing is written to an append-only log **outside** the vault (`~/.cv/audit.log`), so it can be read while everything is locked. Each entry carries the SHA-256 of the one before, so an edited or deleted entry breaks the chain. `cv audit verify` checks it. Entries name who asked: `you`, or `agent:<name>` for a paired app (see [mcp.md](mcp.md#audit)).

## Network

A vault has no direct network. All traffic leaves through one egress proxy run by `cv daemon`, which:

- allows only the hosts on the vault's allowlist (for example Azure sign-in, Azure Resource Manager, and your cluster API servers), so even a compromised vault can't send secrets elsewhere;
- logs each connection: destination, time, bytes, and the command that caused it.

It logs connection details, not content. Logging content would mean intercepting TLS, and the log would then be full of tokens.

## No base image: a vault is the kernel, the agent and its disk

There is no system image (lab e16, decided 2026-12-18). A vault boots the Alpine `linux-virt` kernel with an initramfs (`scripts/build-images.sh`, no Docker) holding only:

- the agent (`src/guest/agent`, static Go) as `/init`, and the 13 kernel modules it loads;
- `mke2fs` from Alpine 3.25 (musl, 7 apks pinned by SHA-256), to format a new data disk;
- **the agent's own TLS roots** (`/etc/ssl/certs/ca-certificates.crt`): the same Microsoft trusted roots as the `certs` runtime, extracted at build time from its pinned RPMs (`go run ./src/cmd/cv-runtimes ca-bundle`). The agent's HTTPS clients (the git HTTPS proxy, client-go and kubelogin) use them, so they work with no runtime installed.

The VM has one disk: the encrypted data disk (`/dev/vda`). The agent stays in the initramfs and never chroots. It does what a root filesystem would: mounts `/dev`, `/dev/pts`, `/dev/shm` (Python multiprocessing), `/proc`, `/sys`, `/tmp`; sets the hostname `vault`; writes a skeleton `/etc` (passwd, group, hosts, nsswitch.conf, hostname, os-release). **A new vault starts empty:** no shell, no tools, no network rules.

### Runtimes

Programs need shared files (glibc, Python, bash, CA roots). These come as **runtimes**: layers of pinned Azure Linux 3 RPMs, listed with URL, size and SHA-256 in `src/cmd/cv/manifest/runtimes.json` (embedded in the engine):

| Runtime | Depends on | Holds | Download |
|---|---|---|---|
| `certs` | | ca-certificates (p11-kit source; the agent writes the PEM bundle `update-ca-trust` would) | 0.7 MB |
| `libc` | | glibc and the shared libraries several runtimes use (openssl, zlib, ncurses, readline, …) | 9 MB |
| `shell` | libc | bash, coreutils, ps (procps-ng), which, tar, less, vi (vim), jq, sed, grep, find, awk; no curl | 10 MB |
| `python` | libc | Python 3.12 (sqlite, no CLIs it doesn't need) | 12 MB |
| `git` | libc, shell | git with libcurl (no perl, no python, no curl CLI) | 17 MB |
| `tzdata` | | zoneinfo; no plugin needs it today | 0.4 MB |

**Users never pick runtimes.** Each plugin declares what its tools need (`runtimes` in `manifest/plugins.json`): Azure CLI and Linode need libc, python and certs; Kubernetes, GitHub CLI and DigitalOcean (static Go tools) need certs; Shell needs libc and shell; Shell's git extra needs git. Adding a plugin installs its missing runtimes first, in dependency order, under the same single Touch ID, whose prompt lists them. Removing a plugin removes every runtime no remaining plugin needs (dependents first); the agent refuses to remove a runtime a plugin or another runtime still declares.

In the vault (`src/guest/agent/runtimes.go`, `src/guest/rpmx`):

```
/root/.cv/runtimes/<name>/<version>/root/   one unpacked layer (pure-Go RPM unpacker; /lib64 and /usr/lib64 land in /usr/lib)
/root/.cv/runtimes/<name>/current           symlink, switched atomically
/run/cvskel                                 the agent's /etc files
/cvroot/<gen>                               overlay: skel + every runtime (dependents on top), tmpfs upper,
                                            with /dev /proc /sys /tmp /root /run/cv bound in
```

Every program (commands, the shell, plugin checks, kubectl for kubeconfig imports, `gh auth token` for the git proxy) runs chrooted in the current generation, looked up there with `openat2(RESOLVE_IN_ROOT)`. Installing or removing a runtime builds a new generation; programs already running keep theirs until they exit. RPM scriptlets never run; their two needed effects are redone in Go: ldconfig's SONAME links and the CA bundle. Tools without a shell runtime start through `cvexec` launchers (the agent binary as a script interpreter), such as az's (`PYTHONPATH=…/site-packages python3.12 -sm azure.cli`); a launcher started by the agent itself (a client-go exec plugin such as kubelogin calling az) enters the vault's root first.

`go run ./src/cmd/cv-runtimes repodata|resolve|fetch|ca-bundle` regenerates the pins from Azure Linux 3's repodata: it computes each runtime's closure, subtracts what its dependencies hold, cuts the `ignore` list (printed), and fails on an unresolved requirement or a package in two runtimes. Pins are regenerated on purpose, never at install time.

### The Shell plugin

A plugin like the others, first in the catalog: runtimes libc and shell, no files of its own. Without it the vault has no bash: the shell port and `cv shell` refuse with a message saying to add it, and the app shows no Shell tab. Its tab offers extras with Install buttons, starting with **git (in the shell)**, which brings the git runtime; removing the Shell removes its extras too.

## Plugin tools: downloaded on the Mac, installed per vault

Adding a plugin from the vault's **+** tab (labs e14, e16, decided 2026-12-18):

1. **One Touch ID.** The prompt names the plugin, its pinned version, the runtimes it brings, the download size and the hosts the vault may reach afterwards.
2. **The engine downloads on the Mac.** The pins (URL, SHA-256, exact size, how to unpack, the tool's check command, the runtimes it needs) are in `src/cmd/cv/manifest/plugins.json` and `runtimes.json`, compiled into the engine binary. Each file is fetched with Go's `net/http` (TLS verified, https-only redirects, capped at the pinned size) into a temporary folder under `~/.cv/downloads`, and its SHA-256 is checked. A mismatch stops the install before anything reaches the vault. The folder is removed afterwards and at every engine start.
3. **Streamed into the vault** over the admin port (vsock 1028, op `runtime-install` for each missing runtime, then `install`: a JSON header, then the files). The vault never gets a download host in its rules.
4. **The vault checks the SHA-256 again**, unpacks into `/root/.cv/tools/<plugin>/.staging-<version>/` on the encrypted disk (tar.gz, zip, an RPM through the agent's own unpacker, or hashed wheels into an offline venv with `pip --no-index --require-hashes`), and runs the tool's check in the vault's root. It refuses a plugin whose runtimes aren't installed. Only then does it move the folder to `/root/.cv/tools/<plugin>/<version>/` (with `runtimes.json`), switch the `current` symlink atomically, and write shims in `/root/.cv/bin`. The previous version is kept for rollback; older ones are deleted.
5. **Then the plugin's network rules turn on** (`vault.json` providers).

| Plugin | Pinned tools | Download | Unpacked |
|---|---|---|---|
| Kubernetes | kubectl 1.38.0 | 54 MB | binary |
| Shell | none: runtimes libc and shell | 19 MB with its runtimes | |
| Azure CLI | Microsoft's az 2.94.1 RPM for Azure Linux 3, kubelogin 0.2.22 | 53 + 21 MB, plus libc, python, certs | RPM (cvexec launcher on the python runtime), zip |
| GitHub CLI | gh 2.108.0 | 13 MB | tar.gz |
| DigitalOcean | doctl 2.19.0 | 22 MB | tar.gz |
| Linode | linode-cli 5.71.0, 20 wheels with locked hashes | 4 MB | offline venv |
| Git | none: SSH and HTTPS are the agent's own code | | |

**Update** installs the newly pinned version the same way. If the new version doesn't run (before or after the switch), the vault keeps or switches back to the old one. **Remove** (Touch ID) deletes `/root/.cv/tools/<plugin>`, its shims and its sign-in (`~/.azure`, `~/.config/gh`, `~/.config/doctl`, `~/.config/linode-cli`; for Kubernetes `~/.kube` only when you confirm, which also drops the clusters' approved addresses), then the plugin and its rules. **Staging folders** left by a cut-off install are deleted at every unlock (boot) and before every install.

**Vaults from before** (made with a base image) boot on the new path: the data disk is the same dm-crypt volume, now `/dev/vda`, so files, sign-ins, SSH keys and the git setup stay. At boot the agent sets aside tool folders without `runtimes.json` (they were built for the old base; deleted at the next boot) and audits it; each plugin's tab then shows **Reinstall needed** with one button (Touch ID, then the same install with its runtimes). Their git hosts are read as presets (github.com becomes the GitHub preset). Nothing downloads without a touch. Tested with a vault made by the previous build (`CV_OLD_VAULT_HOME`, `TestOldVaultMigratesInRealVault`).

Every step is audited: `vault.plugin` entries for runtime installs and removals, and for plugin install, update and remove (version, files with SHA-256 prefixes, result, duration; sign-in paths deleted), and `vault.settings` for the rules.

## Git over HTTPS

Besides SSH keys, the Git plugin can carry git's HTTPS traffic (lab e13):

```
git (Mac) ──http──► 127.0.0.1:<port> (engine, per vault) ──vsock 1029──► vault git proxy ──https──► github.com
   X-CV-Token: cv_<local>         checks + strips it                       adds Basic x-access-token:<token>
```

- **Hosts are picked, not typed.** The Git plugin starts with none. "Add git host" offers presets: **GitHub** (`github.com`), **GitLab** (`gitlab.com`), **Bitbucket** (`bitbucket.org`), **Azure DevOps** (`dev.azure.com`, `*.visualstudio.com`), or **Custom…**, a pattern where `*.x` covers one more label and `**.x` any depth (as in `runner.Match`); a bare `*`/`**`, a wildcard elsewhere, or fewer than two labels after it is refused. The sheet shows exactly the hosts that get the token (op `git-host-check`) before Touch ID. Each entry has a token source (GitHub CLI's sign-in, GitHub only; or a token set in the Shell) and a push switch. Adds, changes and removes are audited (`git host added/changed/removed`).
- **GitHub's LFS:** the batch API is on github.com and goes through the vault; the objects move on presigned, short-lived links to GitHub's storage hosts, which git-lfs on the Mac follows directly. The vault's token never goes there, so the preset adds no storage host to the vault's rules.
- **In the vault** (`src/core/gitproxy`): the vault adds an entry's token only to requests whose host matches that entry's patterns; any other host is refused before a token is read. Only smart-HTTP and Git LFS paths (`info/refs?service=…`, `git-upload-pack`, `git-receive-pack`, `info/lfs/…`), no dumb HTTP, no `..`, only hosts set up for the vault. A per-host **push switch**. An upstream **401 becomes a 403** with a text message, so git never asks a credential helper or the Keychain. One shared HTTP transport (one per request leaked a vsock slot per request). Same-host LFS hrefs are rewritten back to the Mac listener without their per-action `Authorization`. Every request is audited (method, kind, repo, status, bytes, duration; denials with their reason).
- **The token** is read inside the vault for each request: from GitHub CLI's sign-in in the same vault (`gh auth token`, run by the agent, never by the engine), or from a token set in the vault's Shell with `cv-git-token <key>` (hidden prompt; `~/.cv/git/tokens/<key>` on the encrypted disk, where the key is the preset, such as `gitlab`, or the custom pattern with `*` as `_`; the Git tab shows the command). It never reaches the Mac. The proxy is agent code with the agent's own TLS roots: it needs no runtime, so the Git plugin installs nothing.
- **On the Mac**, the engine keeps a plain-HTTP listener on `127.0.0.1` per vault (stable port) that needs a random local token (`~/.cv/vaults/<v>/git.token`) in `X-CV-Token`, compared in constant time and stripped. Locked: 503 with a one-line message.
- **Scope**, chosen in the Git tab. The app shows the exact one-line `git config --global --add …` include to paste; it never edits `~/.gitconfig` itself:
  - *global while unlocked:* include `~/.cv/git/active.gitconfig`. The engine fills it with `https://<host>/` rules on unlock, and empties it on lock (before the VM stops), at the end of the window and at engine start, so locked falls back to your own git login;
  - *a folder:* `includeIf "gitdir:<folder>/"` of `~/.cv/git/<vault>.gitconfig`;
  - *an alias:* include `~/.cv/git/<vault>-alias.gitconfig`, then use `vault-github:owner/repo` (also `vault-gitlab:`, `vault-bitbucket:`, `vault-azure:`; `vault-visualstudio:<org>.visualstudio.com/…`; a custom host `vault-<host>:`; a custom wildcard `vault-<domain>:<host>/…`, since git can't rewrite a wildcard host). Alias rules never go in the active file: without a rule, git would read `vault-github:` as an SSH host.
- Adding a host, turning pushing on or adding a scope asks for Touch ID; each pattern joins the vault's rules as `<pattern>:443`.
