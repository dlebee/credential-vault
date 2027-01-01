# Architecture

## Pieces

```
 macOS host                                   vault VM (Linux, own kernel)
┌──────────────────────────────┐   vsock    ┌──────────────────────────────┐
│ cv daemon (signed, Go)       │◄──────────►│ cv-agent                     │
│  - Touch ID / Secure Enclave │            │  - unlocks LUKS disk at boot │
│  - boots VMs (VZ framework)  │            │  - checks the disk header    │
│  - unlock windows, TTLs      │            │  - runs provider plugins     │
│  - 127.0.0.1 listeners       │            │  - holds the real credentials│
└──────▲───────────────▲───────┘            └──────────────────────────────┘
       │               │
   cv CLI         credential-vault mcp (stdio launcher for AI apps) ──► ~/.cv/run/app.sock
```

Everything is Go except a small Swift/Objective-C piece for the Secure Enclave and Touch ID (see [../src/README.md](../src/README.md)). `cv` and the runner ship as one signed binary. The runner lives in `cv daemon`, which `launchd` starts.

- **cv-runner** (`src/runner`): boots vaults on Apple's Virtualization.framework. It's the only thing that talks to a vault. It has no console, no ssh, no shared folders and no host-side sockets for the VM. It's signed with a Developer ID, uses the hardened runtime and library validation, and is installed root-owned.
- **cv-agent** (`src/guest`): runs inside the vault. An initramfs hook receives the disk key over vsock. After boot, the agent serves requests from the runner and loads the provider plugins.
- **cv** (`src/cli`): the user's command line. It talks to the runner.
- **MCP server** (`core/mcp`, see [mcp.md](mcp.md)): served by the app on its socket, `~/.cv/run/app.sock` (0600 in a 0700 folder; other users are refused). An AI app starts `credential-vault mcp --token-file …`, the app's own helper, which relays MCP over stdio to the socket. There is no HTTP listener. Tools: `list_vaults`, `describe_vault`, `get_vault_activity`, `whoami`, `unlock_vault(vault, reason, minutes?)`, `lock_vault`, `add_temporary_rule` and `remove_temporary_rule`. They never return secrets, tokens or command output, and there is no `run` tool.
- **Providers** (`src/providers/*`): one plugin per kind of credential. Each provider has a guest part (holds and uses the credential) and an optional host part (the stand-in the user's tools see).

## Keys and unlock

1. **Setup** makes one random 32-byte master key for the installation. The unlock rule splits it into shares (Shamir), and each share is sealed to an unlock method: Touch ID is a Secure Enclave P-256 key made with `[.privateKeyUsage, .biometryCurrentSet]`, which can't be exported. Each method's record in `identity.json` names the public key its share is sealed to, under a MAC from the state key, and a share is sealed only to that recorded key ([known-risks R8, R16](known-risks.md)). The recovery code seals the master key a second time. Each vault has its own random 32-byte disk key, sealed to the master key with AES-256-GCM and bound to the vault's name. The Mac stores the sealed keys and the Secure Enclave handles, never a key in the clear.
2. **Unlock** asks for approval with the vault's name and the reason, rebuilds the master key in memory, opens that vault's disk key and wipes the master key. The disk key does not depend on the boot image. Instead, a packaged build boots only the kernel and initramfs whose SHA-256 was linked into the app when it was built: it copies both into a private folder as read-only files, hashes the copies, boots them, and looks at the copies again once the vault's agent answers and before the key leaves. A file that doesn't match stops the unlock, and no key is sent. On macOS the folder is under root-owned folders on a filesystem the system mounted; if any filesystem was mounted, unmounted or remounted on the Mac since the copies were made, or the app was stopped and continued, the key is not sent and the start is done again from new copies, up to 3 times. A copy whose change time could not be read within 1 millisecond of making it is made again. What this leaves open is in [known-risks R17](known-risks.md). (A development build with no digests linked in boots the files it is given.) A packaged macOS build also checks its own page files against a digest linked into the app, once at start, and serves them from memory ([known-risks R19](known-risks.md)).
3. **The key is delivered once**, over vsock, to the agent in the initramfs, and the app's copies are wiped then, or when the start fails. It never appears on the kernel command line. In the vault, the disk's LUKS2 header is read once and checked before the key is used: only what a vault's own format writes passes (one keyslot, `aes-xts-plain64`, no tokens or flags). `cryptsetup` opens the disk from that checked copy (`--header`, `--key-file=-`), and the opened mapping must be `aes-xts-plain64` over the vault's disk before anything is mounted. A disk is formatted only when the Mac says the vault is new; otherwise a missing or refused header fails the unlock. The app also marks a disk as used at its first unlock (`disk.img.used`): a used disk that is missing or empty is refused, never made again.
4. VM save/restore is never used, because it would write guest RAM, key included, to disk.
5. **Lock**, or the end of the window, cuts access first: the window closes, open channel connections are cut and the VM is stopped. Only then do the vault's plugins get a bounded time (3 seconds, together) to stop. Every loopback port and socket of an installed plugin stays bound from the app's start until the plugin is removed or its vault destroyed, so no other program can take one: while the vault is locked, during an update (a channel whose definition changed is bound again on the same port), and when a plugin did not start. A held port passes nothing on: only a plugin that started from checked files in an open vault is served, and a paused one answers that it is not running (503 on an http channel). A port another program already holds when the app starts is not moved; it is recorded (`plugin.ports.not-held`) and shown in the vault's header ([known-risks R14](known-risks.md)).

## Approvals

An unlock opens the window. Inside it, some actions ask for a fresh approval of their own: adding, updating or removing a plugin, a new network address, changing the unlock window or the shells switch, keeping a vault open longer, turning MCP on and pairing an app. The prompt's sentence is written by the app; a reason that comes from a plugin or a paired app is cleaned and quoted as theirs.

An approval means meeting the unlock rule now: each method releases its share, and the rebuilt master key must match the installation's check. A method that only answers "yes" can't approve. Once the state key is in memory ([known-risks R8](known-risks.md)), the rebuilt key must also be the one already in use and the rule must be the one the app recorded. An installation with vaults whose unlock rule has no record that checks out (an update from an earlier release, or files stripped by another program) approves nothing until the trust question at the next unlock is answered; that question names the unlock rule being trusted.

**Approvals are checked on the Mac only.** The agent in the vault does not check them: it acts on what the app sends it. So an approval protects against other programs asking the app for something; it does not protect against code that runs as the app, or root, while a vault is open ([known-risks R1](known-risks.md)).

## Integrations: secrets from 1Password

An **integration** connects the app to another program on the Mac. You turn it on once, in Settings → Integrations; everything is off until then. An integration can bring a **bridge**, which carries one kind of thing. 1Password brings a bridge for secrets. A plugin knows nothing of either: it asks the app for a secret as before (`askSecret`).

1. The plugin asks; the app draws its secret prompt. Paste the token, or press **Choose from 1Password…**.
2. The app lists the items with `op item list` (`core/onepassword`) and shows their names, 1Password vaults and kinds in a native window with a search field. With several 1Password accounts and none set in Settings, it asks which one first. A plugin that needs an SSH private key says so (`want: "ssh-private-key"`): the list then has the SSH Key items first, then Documents, then the rest, since `op`'s list does not say which items have a file.
3. The app asks for one approval that names the item, the 1Password vault, the account when it is known, the plugin and the vault. Nothing secret is read before it. Names from 1Password can be someone else's words, so they are cleaned and quoted, and the item is read by its ID.
4. The app gets that one item with `op`, or only its private key for an SSH key. An item can have secret fields and files; a file is read with one more `op`, by its ID and never to disk, and may be 64 KB at most. With one of them the app takes that; with several, a window asks which, by name. For an SSH key it does not ask when only one thing in the item can be one: a field with a private key in it, or a file that is not a `.pub`. The rest of the item is wiped.
5. The value goes to the plugin's daemon in the vault, the way a pasted one does. The plugin's WASM hears only "delivered", "cancelled" or that it failed. The choice is not kept.

The item's secret reference from 1Password (`op://vault/item/field`; for an SSH key also with `?ssh-format=openssh`) can also be pasted in the prompt. The approval then names the field, the item, the 1Password vault, and the account when one is set, and the app runs `op read` for that one reference. Text that starts with `op://` is always taken for a reference: with the integration off it is refused, not saved.

1Password asks too, in its own window and for the whole account, and ties what you allow to the terminal session `op` runs in. So each choice gets a session and a terminal of its own, and every `op` it needs runs there: 1Password asks once, before the list, and that one answer covers the whole choice. From then on, what guards the read is the app's own approval, which names the item. The session is led by a small fixed `/bin/sh` script that only the app can give work to, through a pipe. It ends, with all it started, when the choice is done, cancelled or failed, when its time is up, the vault locks or the app is gone. It is never used for another choice; a pasted reference has one of its own. `op` starts only when its code signature is 1Password's, with none of the app's `OP_` environment variables. The app keeps no 1Password sign-in, and lists items only while you choose one. macOS only for now.

## Per-vault limits

Each vault has its own Secure Enclave keys, disk and window. A stopped vault costs only disk space. A running one costs a few hundred MB to 2 GB of RAM, depending on what it holds.

## Pairing AI apps (MCP)

MCP is off until you turn it on in **Settings → MCP**, which asks for approval. There is no network listener: an AI app starts the app's helper (`credential-vault mcp --token-file …`), which talks to `~/.cv/run/app.sock`. An app can't just connect: **you** pair it first (details in [mcp.md](mcp.md)):

1. **Add pairing…**: you type its name, such as "Claude Code", and approve.
2. The app makes a random code, writes it to `~/.cv/mcp/<name>.token` (0600) and keeps only its SHA-256 in `~/.cv/mcp/pairs.json`.
3. Every message is checked against the pairing again: unpaired or switched off, it stops at once.

The client's name in every prompt and audit entry comes from its pairing, never from the request: "unlock vault “dev” for 10 minutes because Claude Code asked: “…”". A paired app can still only *ask*; each unlock still needs your approval. Each pairing has one prompt at a time, and three requests in a row that were not approved pause it for 10 minutes.

## Protected shell

`cv shell <vault>` always asks for a **fresh** Touch ID, even inside an open window, then opens a shell inside the vault. It's how you sign in the first time (`az login --use-device-code`) and fix things by hand. The shell times out on its own, and every command typed in it goes to the audit log. Agents can't open one. Shell requests from a terminal are asked one at a time, and three in a row that were not approved pause them for 10 minutes; shells opened in the app's window are not paused.

## Tools on this Mac: one switch per vault, and the order of the vaults

Every plugin that serves a tool on the Mac has its switch per vault: off in one vault never changes another. A tool works with the vaults that are open and on.

| Tool | More than one vault is open and on |
|---|---|
| az, gh, wrangler | the top one is used; for az, `CV_VAULT=<name>` names another |
| git, ssh | all of them; for a host that two vaults have, the top one |
| kubectl, kvo | all of them; the order is only the order they are listed in |
| kvoadm | one cluster and folder per approval, as before |

"Top" is the order of the vaults in **All vaults**, which you change by dragging, with the arrow keys or with the small buttons. New vaults come last. When the top vault locks, the next open one takes over. A tab says so when another vault above it is used.

- **Switches** (`core/engine/switches.go`, for az, git, kubectl and wrangler): `<root>/switches/<plugin>/<vault>.json`, written after the app's own approval, with a MAC over the plugin, the vault and this creation of the vault. `plugin.wasm` can ask for the approval and can switch off; it cannot switch on by itself. ssh, kvo and kvoadm have records of their own of the same kind. gh's is a setting of its plugin, on by default ([R10](known-risks.md)).
- **What the tool's own file gets** (a block in `~/.zshrc` or `~/.gitconfig`, the link at `~/.kube/config`, wrangler's two settings) goes in with the first vault and out with the last. It only says where the app is. The app's own files behind it are written again when a vault opens or locks, a switch changes or the order changes (`core/engine/follow.go`); `cv` and wrangler's address look at each run and each request.
- **The order** (`core/engine/vaultorder.go`): `<root>/vault-order.json`, with a MAC. Changing it needs no approval: it gives no program anything, it only picks among vaults you already switched on and opened. The MAC is there so that no other program picks for you; an order that does not check out is not used, and the vaults are then by name. Right after the app starts, before the first unlock, saving it may ask once, to load the key for the MAC.
- **From an earlier version** (one switch for the whole Mac): what was served stays served, and what was not stays off. az: every vault with Azure CLI, when the app's own record says it was on; a record that does not check out stays off and is left for **Trust changed files**. git: every vault with Git, when the app's include was in `~/.gitconfig`. kubectl: every vault whose clusters were in the shared kubeconfig while it was open, when `~/.kube/config` was the app's link. wrangler: the one vault it was on for, when that vault has the placeholder that the settings have. The marks for git and kubectl carry no MAC, and that is enough: a program that can write them can just as well include the vault's exported file itself. This is done once per plugin, and nobody is asked.

## gh in Terminal

gh on the Mac uses the sign-in of an open vault that has the GitHub CLI, unless the switch in that vault's GitHub CLI tab is off. The app points `~/.config/gh` at a folder of its own that holds your gh settings, the path of the vault's socket and a placeholder token. gh sends its API calls to that socket; the vault drops the placeholder and adds the real token, only for GitHub's own hosts. While the switch is off, or before the app has said it is on, the socket answers 403 without reading the token. The sign-in is changed from the tab, not from the Mac's gh. The [plugin's README](../plugins/github-cli/README.md) has the details, [known-risks R10](known-risks.md) what this leaves open.

## Audit log

Unlocks, locks, refused approvals, installs, rule changes and connection decisions are written to an append-only log **outside** the vault, one per vault under `~/.cv/audit/<vault>/` and one for the installation (`~/.cv/audit/_install/`), so they can be read while everything is locked. Each entry carries the SHA-256 of the one before, so an edited or deleted entry breaks the chain. The head of each log carries a MAC from the state key when that key is in memory; entries written without it are marked afterwards (`log.unsealed`), and a log that repaired its own files says so (`log.repaired`). Beside each log's folder an anchor file (`<name>.anchor.json`) records how far the log was last MACed. With an anchor that checks out, a log that was emptied, cut back before the anchor or stripped of its MAC takes no more entries, and plugins are refused secrets from that vault; the vault's Activity page then offers to set the old files aside (kept in a `set-aside-…` folder) and start a new log, after an approval, whose first entry is `log.started-over`. A log put back together with its older head and anchor is not detected, and a deleted anchor turns the refusal into a note ([known-risks R18](known-risks.md)). What a plugin records about itself is kept under `plugin.event.<name>`, so it can't read as one of the app's own entries. Entries from a paired app carry its pairing (see [mcp.md](mcp.md#audit)).

## Network

A vault has no direct network. All traffic leaves through one egress proxy run by `cv daemon`, which:

- allows only the hosts in the vault's network rules (for example Azure sign-in, Azure Resource Manager, and your cluster API servers). A compromised vault can reach only those hosts. That is not the same as "can't send secrets out": an allowed service that many customers share (GitHub, Azure, Cloudflare) can still receive data into someone else's account there;
- applies the rules to the whole vault: a host any plugin was allowed can be reached by every daemon in the vault, and the plugin and daemon names on a connection are the daemon's own claim. The approval for a rule says so ("Allow vault … to reach …, asked by …");
- refuses a TLS hello whose server name is missing or differs from the host asked for, and one that carries Encrypted Client Hello, the codepoints its drafts used (0xfe08 to 0xfe0c) or the older encrypted server name extension (0xffce), since the name it shows would be a cover name. For a rule that names an IP address (only the two Kevaso plugins can ask for one) the hello must have no server name, as TLS has none for an address. It reads the first hello only: a second hello after a HelloRetryRequest is not inspected, and on a rule that allows plain streams a TLS hello sent after a plaintext start (STARTTLS) is not inspected either;
- opens a way without a rule in one case: while Kevaso Admin signs in over SSH, after an approval that names it (`core/egress/passage.go`). It is in memory, for one host and port, for minutes; the one to the SSH port is for one connection. As above, which plugin uses it is the daemon's own claim;
- audits each decision: destination, rule, and the plugin and daemon names the connection gave.

It records connection details, not content. Logging content would mean intercepting TLS, and the log would then be full of tokens.

## No base image: a vault is the kernel, the agent and its disk

There is no system image (lab e16, decided 2026-12-18). A vault boots the Alpine `linux-virt` kernel with an initramfs (`scripts/build-images.sh`, no Docker) holding only:

- the agent (`src/guest/agent`, static Go) as `/init`, and the 13 kernel modules it loads;
- `mke2fs` from Alpine 3.25 (musl, 7 apks pinned by SHA-256), to format a new data disk;
- **the agent's own TLS roots** (`/etc/ssl/certs/ca-certificates.crt`): the same Microsoft trusted roots as the `certs` runtime, extracted at build time from its pinned RPMs (`go run ./src/cmd/cv-runtimes ca-bundle`). The agent's HTTPS clients (the git HTTPS proxy, client-go and kubelogin) use them, so they work with no runtime installed.

The VM has one disk: the encrypted data disk (`/dev/vda`). The agent stays in the initramfs and never chroots. It does what a root filesystem would: mounts `/dev`, `/dev/pts`, `/dev/shm` (Python multiprocessing), `/proc`, `/sys`, `/tmp`; sets the hostname `vault`; writes a skeleton `/etc` (passwd, group, hosts, nsswitch.conf, hostname, os-release). **A new vault starts empty:** no shell, no tools, no network rules.

### Runtimes

Programs need shared files (glibc, Python, bash, CA roots). These come as **runtimes**: layers of pinned Azure Linux 3 RPMs, listed with URL, size and SHA-256 in `core/engine/runtimes.json` (embedded in the app):

| Runtime | Depends on | Holds | Download |
|---|---|---|---|
| `certs` | | ca-certificates (p11-kit source; the agent writes the PEM bundle `update-ca-trust` would) | 0.7 MB |
| `libc` | | glibc and the shared libraries several runtimes use (openssl, zlib, ncurses, readline, …) | 9 MB |
| `shell` | libc | bash, coreutils, ps (procps-ng), which, tar, less, vi (vim), jq, sed, grep, find, awk; no curl | 10 MB |
| `python` | libc | Python 3.12 (sqlite, no CLIs it doesn't need) | 12 MB |
| `git` | libc, shell | git with libcurl (no perl, no python, no curl CLI) | 17 MB |
| `tzdata` | | zoneinfo; no plugin needs it today | 0.4 MB |

**Users never pick runtimes.** Each plugin declares what its tools need (`runtimes` in `manifest/plugins.json`): Azure CLI needs libc, shell, python and certs (shell for kubelogin, which starts az through `/bin/sh`); Linode needs libc, python and certs; Kubernetes, GitHub CLI and DigitalOcean (static Go tools) need certs; Shell needs libc and shell; Shell's git extra needs git. Adding a plugin installs its missing runtimes first, in dependency order, under the same single Touch ID, whose prompt lists them. Removing a plugin removes every runtime no remaining plugin needs (dependents first); the agent refuses to remove a runtime a plugin or another runtime still declares.

In the vault (`src/guest/agent/runtimes.go`, `src/guest/rpmx`):

```
/root/.cv/runtimes/<name>/<version>/root/   one unpacked layer (pure-Go RPM unpacker; /lib64 and /usr/lib64 land in /usr/lib)
/root/.cv/runtimes/<name>/current           symlink, switched atomically
/run/cvskel                                 the agent's /etc files
/cvroot/<gen>                               overlay: skel + every runtime (dependents on top), tmpfs upper,
                                            with /dev /proc /sys /tmp /root /run/cv bound in
```

Every program (commands, the shell, plugin checks, kubectl for kubeconfig imports, `gh auth token` for the git proxy) runs chrooted in the current generation, looked up there with `openat2(RESOLVE_IN_ROOT)`. Installing or removing a runtime builds a new generation; programs already running keep theirs until they exit. RPM scriptlets never run; their two needed effects are redone in Go: ldconfig's SONAME links and the CA bundle. Tools without a shell runtime start through `cvexec` launchers (the agent binary as a script interpreter), such as az's (`PYTHONPATH=…/site-packages python3.12 -sm azure.cli`); a launcher started by the agent itself (az, when kubelogin, which the Azure CLI plugin runs for AKS sign-ins, calls it) enters the vault's root first.

`go run ./src/cmd/cv-runtimes repodata|resolve|fetch|ca-bundle` regenerates the pins from Azure Linux 3's repodata: it computes each runtime's closure, subtracts what its dependencies hold, cuts the `ignore` list (printed), and fails on an unresolved requirement or a package in two runtimes. Pins are regenerated on purpose, never at install time.

### The Shell plugin

A plugin like the others, first in the catalog: runtimes libc and shell, no files of its own. Without it the vault has no bash: the shell port and `cv shell` refuse with a message saying to add it, and the app shows no Shell tab. Its tab offers extras with Install buttons, starting with **git (in the shell)**, which brings the git runtime; removing the Shell removes its extras too.

## Plugin tools: downloaded on the Mac, installed per vault

Adding a plugin from the vault's **+** tab (labs e14, e16, decided 2026-12-18):

1. **The install screen, then one approval.** A plugin is a release: `cvplugin.yaml`, the files it names and `SHA256SUMS`. Its manifest gives each tool a version range (or an exact pin with URL and SHA-256), not a file. The app asks the tool's publisher (dl.k8s.io, GitHub releases, PyPI, Azure Linux 3 packages) for the newest version in the range and its published checksum, at each install and each update. The install plan the screen is drawn from holds each tool's resolved version and who published its checksum, the daemons and the hosts the vault may reach. The approval prompt itself names the plugin (its name in quotes and its id), the vault, where the plugin comes from when that isn't the official repository, and any optional tools chosen.
2. **The result is a lock, and the lock is what is installed.** The exact version, URL and SHA-256 of each tool are written to `tools.lock` next to the plugin's files, and covered by the plugin's MAC ([known-risks R8](known-risks.md)). The app downloads each file on the Mac (TLS verified; redirects stay on `http`/`https`) and checks its size and SHA-256 against the lock before anything reaches the vault. Checked files are kept in `~/.cv/cache/downloads` under their SHA-256 and used again only when their bytes still hash to that name. **What is trusted is the publisher at the moment of the install or update:** nothing in the app says which build of a tool is the right one, only that the file matches what the publisher listed then. A tool whose source publishes no checksum is refused. Runtimes are different: their files are pinned in the app.
3. **Streamed into the vault** over the admin port (vsock 1028, op `runtime-install` for each missing runtime, then `install`: a JSON header, then the files). The vault never gets a download host in its rules.
4. **The vault checks the SHA-256 again**, unpacks into `/root/.cv/tools/<plugin>/.staging-<version>/` on the encrypted disk (tar.gz, zip, an RPM through the agent's own unpacker, or hashed wheels into an offline venv with `pip --no-index --require-hashes`), and runs the tool's check in the vault's root. It refuses a plugin whose runtimes aren't installed. Only then does it move the folder to `/root/.cv/tools/<plugin>/<version>/` (with `runtimes.json`), switch the `current` symlink atomically, and write shims in `/root/.cv/bin`. The previous version is kept for rollback; older ones are deleted.
5. **Then the plugin's network rules turn on** (`vault.json` providers).

**At later unlocks nothing is resolved again.** Tools and runtime layers stay on the vault's encrypted disk. When one is installed, the vault answers with the digest of the list of files it unpacked (path, mode, size and SHA-256 of each), and the app keeps that digest on the Mac, outside the vault. At each unlock the app sends it back; the vault reads the files again and answers "installed" only when they are the ones on that list, removing files that were added beside them. Otherwise the app pushes the locked file again and records `tool.changed`. The app then sends the vault the full list of tools and runtime layers its installed plugins need (op `expect`), before any daemon starts and again after an install or update on an open vault. The vault keeps the listed entries it checked since it started, removes everything else from the tools and runtimes folders (the count is recorded as `tool.unlisted.removed`), and builds the root that programs run in from checked layers only. The app's record of digests (`installed.json`) carries a MAC from the state key. The vault's own answer is taken without a digest once per vault, for what was installed before the record; after that, a tool the app has no digest for is installed again without asking ([known-risks R13](known-risks.md)).

**Update** resolves each range again, so it can bring a newer build of a tool. An update that asks for anything new (hosts, tools and where each comes from, a tool from another source, runtimes, daemons, local ports or sockets, those of a new daemon included, a socket that becomes a TCP port or a port that stops using TLS, calls between plugins, files on the Mac, or the right to ask for hosts later) shows it first and asks for approval only after that, with a prompt that names up to three of the new addresses (then "and N more"; fewer when the text would be too long) and counts the rest; it then installs exactly the release that was shown. The names in that list are the plugin's own words: a character that would not show or would reorder the line is written out as its code point (`<U+202E>`), and a very long name is cut with an ellipsis. Not compared: `minApp`, and the `http` and `http2` settings of a port that keeps its type and its TLS. The update is compared only with an installed copy that still matches its record: if that copy was changed on the Mac, the prompt says so and everything the new version asks for counts as new. If the new version doesn't run (before or after the switch), the vault keeps or switches back to the old one. **Remove** (Touch ID) deletes `/root/.cv/tools/<plugin>`, its shims, its data folder and its tool's sign-in files (a fixed list for each official plugin id in `guest/supervisor/uninstall.go`; settings stay; for Kubernetes the kubeconfig the plugin wrote in the vault's home and kubelogin's token cache, which therefore stays when only Azure CLI is removed), then the plugin and its rules. A plugin that is not on that list loses its data folder only: what its tool wrote in the shared home stays. From a locked vault the deleting waits for the next unlock; a Remove that returns an error and leaves the plugin installed deletes nothing then. The first unlock of each vault after the app update that brought this deletes, once, whatever plugins that are not installed left in the vault, sign-ins included. **Staging folders** left by a cut-off install are deleted at every unlock (boot) and before every install.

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
- **In the vault** (`src/core/gitproxy`): the vault adds an entry's token only to requests whose host matches that entry's patterns; any other host is refused before a token is read. Only smart-HTTP and Git LFS paths (`info/refs?service=…`, `git-upload-pack`, `git-receive-pack`, `info/lfs/…`), no dumb HTTP, no `..`, only hosts set up for the vault. Each kind of path takes only the methods git and git-lfs use (GET or POST; GET and PUT for an LFS object); any other method is refused with 405 before a token is read. A per-host **push switch**. A redirect on the same git host is rewritten to the Mac listener; one to another host is refused with its name. An upstream **401 becomes a 403** with a text message, so git never asks a credential helper or the Keychain. One shared HTTP transport (one per request leaked a vsock slot per request). Same-host LFS hrefs are rewritten back to the Mac listener without their per-action `Authorization`. The vault reads each LFS batch answer (up to 8 MiB) and refuses one that is not JSON or that still holds the vault's token; links to other hosts keep their own headers, minus an `Authorization` that is the vault's token. For every answer, a header that holds the vault's token, or a text or JSON answer of up to 64 KiB that holds it, turns the answer into a 502; a longer or streamed answer is searched as it passes and stopped before the token. Interim (1xx) answers are not passed on. The activity log records when the channel is used, with byte counts, not each request.
- **The token** is read inside the vault for each request: from GitHub CLI's sign-in in the same vault (`gh auth token`, run by the agent, never by the engine), or from a token set in the vault's Shell with `cv-git-token <key>` (hidden prompt; `~/.cv/git/tokens/<key>` on the encrypted disk, where the key is the preset, such as `gitlab`, or the custom pattern with `*` as `_`; the Git tab shows the command). In the Git plugin (`plugins/git`) a token is pasted on its Hosts tab instead: it is stored with the host names it was pasted for and is used for no other host, and removing the host deletes it. It never reaches the Mac. The proxy is agent code with the agent's own TLS roots: it needs no runtime, so the Git plugin installs nothing.
- **On the Mac**, the engine keeps a plain-HTTP listener on `127.0.0.1` per vault (stable port) that needs a random local token (`~/.cv/vaults/<v>/git.token`) in `X-CV-Token`, compared in constant time and stripped. Locked: 503 with a one-line message.
- **Scope**, chosen in the Git tab. The app shows the exact one-line `git config --global --add …` include to paste; it never edits `~/.gitconfig` itself:
  - *global while unlocked:* include `~/.cv/git/active.gitconfig`. The engine fills it with `https://<host>/` rules on unlock, and empties it on lock (before the VM stops), at the end of the window and at engine start, so locked falls back to your own git login;
  - *a folder:* `includeIf "gitdir:<folder>/"` of `~/.cv/git/<vault>.gitconfig`;
  - *an alias:* include `~/.cv/git/<vault>-alias.gitconfig`, then use `vault-github:owner/repo` (also `vault-gitlab:`, `vault-bitbucket:`, `vault-azure:`; `vault-visualstudio:<org>.visualstudio.com/…`; a custom host `vault-<host>:`; a custom wildcard `vault-<domain>:<host>/…`, since git can't rewrite a wildcard host). Alias rules never go in the active file: without a rule, git would read `vault-github:` as an SSH host.
- Adding a host, turning pushing on or adding a scope asks for Touch ID; each pattern joins the vault's rules as `<pattern>:443`.
