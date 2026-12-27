# Open risks

What credential-vault does **not** fully defend against today. Each entry says what's exposed, when, and what narrows it.

## R1: Root or the kernel while a vault is unlocked

- **What:** while a vault VM runs, its memory, including the disk key and live tokens, belongs to a process on the host. Root can read it, or inject code into the runner and fake an unlock.
- **When:** only while a vault is unlocked and running.
- **Narrowed by:**
  - shutting the VM down at the end of each window;
  - keeping windows short;
  - System Integrity Protection on, which per Apple refuses task ports for hardened processes even to root (**untested**);
  - keeping `sudo` password-protected and not using it in terminals that agents use.
- **Not fixable on macOS** against a kernel-level attacker.

## R2: Same-user processes during a read window

- **What:** any process running as the user can send requests through an open vault's proxy or CLI.
- **Narrowed by:** step-up approvals for writes, exec and secret reads; deny lists for raw-secret commands; short windows; optionally, checking the code signature of the calling process.

## R3: Lookalike approval prompts

- **What:** the keys behind the unlock methods are files under `~/.cv`. The Touch ID key is a blob only this Mac's Secure Enclave can use, but any process running as you can load it and show its own Touch ID prompt, with any text it likes. A touch on that prompt releases that method's share of the master key to that process. When the unlock rule is one method alone, that is the master key, and with it every vault's disk key.
- **When:** any time, also while everything is locked. It still takes your touch.
- **Narrowed by:**
  - the app writes every sentence of its own prompts. They name the vault and the action; words that come from a plugin or a paired app are cleaned and shown in quotes as theirs;
  - a touch that unlocked the Mac a moment ago never counts for a prompt;
  - the app asks you itself before it uses a Secure Enclave key, so a key file swapped for one made without a Touch ID requirement still prompts;
  - an unlock rule that needs two methods means one touch on a lookalike prompt does not give the master key.
- **Not done:** the key is not bound to the app's code signature. That needs a keychain access group, which ad hoc builds can't have (see R8).

## R4: Secrets leaking through output

- **What:** a command run inside a vault prints a secret, for example a token, `--debug` output or `config view --raw`, and the output goes back to the host.
- **Narrowed by:** per-provider deny lists, redaction of known token formats in output, and no interactive shell into a vault.

## R5: Root can read the app's memory

- **What:** after an approval, keys sit in the memory of the Credential Vault process. Root, or code injected into the app, can read them:
  - the **master key**, rebuilt for every approval that goes through the unlock rule, and wiped as soon as that approval has used it;
  - a vault's **disk key**, from the approval that unlocks it until the vault has taken it. That covers the file checks and the VM's boot (the app waits up to 45 seconds for the vault's agent). The key is sent once, and the app's copies are wiped then, or when the start fails. From there on it lives in the VM's memory (R1);
  - the **state key** (R8), derived from the master key at the first approval after the app starts and kept until the app quits. It opens no vault, but whoever has it can write state files the app accepts.
- Wiping is best effort: Go's AES and HKDF code can keep copies the app can't reach.
- **Narrowed by:** none of these keys exist before an approval. Developer ID builds are signed with the hardened runtime, which stops non-root debuggers and code injection. Beyond that, root on the Mac is treated as game over, as R1 says.

## R6: The recovery code skips the unlock methods

- **What:** anyone with the 12-word recovery code *and* a copy of this Mac's `~/.cv` files can open every vault's disk, with no approval and on any computer: the code alone opens the master key sealed in `identity.json`, and the master key opens each vault's disk key. There's one code per installation, not one per vault: vaults keep tools apart from each other, they don't give each tool a different level of protection.
- **Narrowed by:**
  - the code is 128 random bits plus a 4-bit checksum. It is not stretched: the key comes from HKDF-SHA256 with a random salt, so the 128 bits are the whole barrier;
  - it is shown once and never stored; `identity.json` keeps only the master key sealed with it;
  - it is typed into a native prompt, never passed on a command line;
  - a wrong code and a used code are audited (`recovery.rejected`, `recovery.used`).
- **A new code does not retire the old one for someone who kept the old files.** Making a new recovery code seals the same master key again. An earlier copy of `identity.json` still opens with the earlier code.
- Keep the code off the Mac. Losing a vault only means signing in again.

## R7: A paired app's token is usable by any same-user process

- **What:** the MCP token sits in `~/.cv/mcp/<app>.token` (0600). Any process running as you can read it, connect to the app's socket (`~/.cv/run/app.sock`) and ask to unlock *as that app*, so the prompt would say "because Claude asked". Pairings aren't bound to the client's code signature (Claude.app's team ID, or the Claude Code binary), so the app can't tell the real client from a copy of its token. The same process can read vault names, account names and the allow-listed activity through the read tools (R9).
- **Narrowed by:**
  - every unlock still needs your approval, and the prompt names the pairing (never a name from the request) and quotes the cleaned reason;
  - each pairing has one prompt at a time (`busy`), and three requests in a row that were refused, unanswered or withdrawn pause it for 10 minutes (`paused`). The pause is kept in memory: restarting the app ends it;
  - after 20 wrong codes on the socket, one code is checked every 3 seconds;
  - the audit records each connection with the client's own `clientInfo` and the peer pid (`mcp.connect`), each tool call and its result (`mcp.call`), a code nobody has (`mcp.refused`) and each pause (`mcp.paused`);
  - `get_vault_activity` returns only the kinds and fields on an allow-list, and nothing a plugin wrote about itself;
  - the pairing is looked up again for every message, so unpairing or switching it off takes effect on the next one.
- **Future work:** at pairing, record the code signature of the launcher's parent process and refuse sessions from another parent (lab needed: Claude Code can run under node or wrappers).

## R8: Data files are authenticated only from the first Touch ID on

The files under `~/.cv` that decide what a vault may do carry a MAC (`core/statemac`): each installed plugin's record with the SHA-256 of every file in its folder (`plugin.wasm`, the daemons, `cvplugin.yaml`, `SHA256SUMS`, `tools.lock`), the rules file, each vault's unlock window and shells switch, the unlock rule in `identity.json`, the publisher record, each MCP pairing, MCP being on, and the development-folder switch. A file that doesn't match is refused (not used, a `state.refused` audit entry, a clear error), never reset. Settings, Recovery, **Trust changed files** re-MACs everything as it is, after Touch ID, and is audited as `state.trusted`. Independently, `plugin.wasm` and each daemon are compared with the release's `SHA256SUMS` and the asset digests in the installed `cvplugin.yaml` every time they're read.

Three rules hold from the moment the key is in memory:

- **The key is never replaced.** The first approval after the app starts decides it. A later approval whose files open another master key approves nothing (audited with result `other-key`), and an unlock must open the vault's disk key with the master key before that key is kept.
- **The unlock rule is pinned.** `identity.json` carries a MAC of its rule (which methods, how many, each sealed share). The app keeps the rule it accepted or wrote in its own memory and refuses any other `identity.json` until it quits, an earlier one of its own included.
- **A setting is checked before it is sealed again.** Changing a vault's window or its shells switch checks the file as it is after the approval, and seals only the setting the prompt named.

Each activity log's head (its last sequence number and hash) carries a MAC too, written whenever the key is in memory. Entries written while it was not are marked by a `log.unsealed` entry once it is, with their first and last numbers; a log that repaired its own files says so in a `log.repaired` entry. A head MAC that doesn't match fails the log's check.

The MAC key is derived (HKDF, its own label) from the master key, which only a Touch ID approval unwraps. No other anchor works for both ad hoc and Developer ID builds: a keychain access group can't be used (ad hoc builds die with the entitlement, and `check-entitlements.sh` refuses it), the data-protection keychain needs an application identifier ad hoc builds don't have, a legacy-keychain ACL names the ad hoc build's changing hash (a password prompt after every rebuild), and a Secure Enclave key without biometry, like the sealer's, is a handle in a file that any process of the user can use (see R3).

What's left:

- **The first approval after the app starts decides the key.** Until then the state key is whatever master key the files on disk give, once you really approve. Nothing outside those files vouches for it, so a process that swapped `identity.json` and its key files before that approval has its own key accepted for as long as the app runs. It still needs your approval on a prompt of the app's.
- **Before the first Touch ID after the app starts, files can be read but not checked.** The key exists only in the app's memory, from the first approval (unlock, create, setup, or any approval while it's missing) until the app quits. Until then the app shows what it finds, and checks it again before it decides anything: an unlock checks the vault's settings, rules and installed list right after Touch ID and before the VM starts; each plugin file is checked as it's read; installing from a folder checks the switch first. So until that first touch a forged pairing or a forged "MCP on" can list vault names and activity through MCP (both readable from `~/.cv` anyway, R9) and show an unlock prompt naming itself (R7); the unlock is refused right after the touch, before the vault starts, and the forged files are refused from then on.
- **Changing something while everything is locked, right after the app starts, may ask Touch ID once more** (for example blocking a rule): the change needs the key to be MACed.
- **Old versions can be put back.** A MAC proves the app wrote a file, not that it's the latest one. A process that kept an earlier copy of a file (with its MAC) can restore it: a rule you later blocked, a pairing you revoked, MCP or shells you turned off, a plugin version you updated away from. Nothing on disk can tell the copies apart without a counter kept somewhere other processes can't write.
- **An older unlock rule comes back after a restart.** While the app runs, an older `identity.json` is refused. After a restart the app has nothing in memory to hold it to, and an older `identity.json` with its own valid record and its older key files is accepted. So someone who kept those files, and can still meet the old rule, can undo a method you removed or a rule you made stricter.
- **An activity log rolled back is not noticed.** An older copy of a log, with the head and MAC it had then, still checks out. Entries written since are gone without a trace in that log.
- **Deleting the publisher record isn't noticed.** It only loosens "first repository wins" for ids outside the catalog; each install still asks Touch ID and shows the repository. Deleting any other state file only takes access away.
- **Upgrade and the adopted mark.** An installation made before state MACs has none. At its first unlock the app asks a second Touch ID ("Trust the plugins, network rules and settings already on this Mac") and MACs what is there, audited as `state.adopted`; after that a file without a MAC is refused. A process that deletes the mark from `identity.json` (and strips the MACs) gets that same question again at the next unlock, with a warning that the files were trusted before (unless it also removed the installation's audit log, `~/.cv/audit/_install`). Answer no unless you reset Credential Vault yourself. Until that unlock, such an installation reads its files as unchecked, as before this change.
- **Root, or a process that can read the app's memory, can forge state** while the key is in memory (R1, R5).
- **Dev builds** accept an installed plugin file that differs from its record when it equals the file in the app bundle's `dev-plugins` (dev builds copy those over installed plugins at start), and record it. A process that can write the dev app bundle can change those. Release builds don't do this.
- Not covered: memory, CPU count, labels, vault names, appearance and the other app settings, "Let paired apps see vault names", last-used times. None of them gives access.

## R9: The identity card is readable while locked

- **What:** `~/.cv/vaults/<v>/identity.json` holds account names and emails (GitHub login, Azure user plus subscription and tenant names, DigitalOcean and Linode emails, context names, git hosts). It must be readable while the vault is locked, so it isn't encrypted. Any process running as you can read it, as it can `vault.json`, and every paired app gets it through the tools.
- **Narrowed by:** names only, never tokens or tenant and subscription IDs; 0600; cleared on sign-out detection and plugin removal; removed with the vault.

## R10: gh in Terminal runs as any same-user process

- **What:** while a vault with the GitHub CLI is open and "gh in Terminal" is on, any process running as you can run `~/.cv/bin/gh` (or dial `~/.cv/run/exec.sock`) and use the vault's GitHub sign-in, e.g. `gh api` with any endpoint the token allows. That's the same model as the stand-in kubeconfig and the git route: the unlock window is the consent.
- **Narrowed by:** a locked vault refuses; changing the sign-in needs a fresh touch; commands that print the token are refused and token shapes are hidden in the output; the Mac can't inject `GH_TOKEN`, a pager, an editor or another host; every run is audited with the peer process. The deny list parses arguments and isn't a boundary on its own: gh aliases made earlier in the vault's Shell tab still expand inside the vault.
- **Future work:** a per-run fresh touch as an option; refuse gh aliases inside the vault when streamed.

## R11: az in Terminal runs as any same-user process

- **What:** while a vault with Azure CLI is open and "Use this sign-in for az in Terminal" is on, any process running as you can run `az`, or send its own requests with the exported placeholder, and act in Azure as the vault's account. That's the same model as gh and the stand-in kubeconfig: the unlock window is the consent. Changes in Azure aren't confirmed one by one.
- **Narrowed by:** off by default, and switching it on needs approval; a locked vault answers nothing; the token never leaves the vault and goes only to Microsoft's own hosts for its audience; placeholders are signed, and the files that hold them are 0600; the vault's network rules decide which hosts can be reached.
- **Not covered:** secrets that are a command's own answer (registry tokens, storage keys, SAS links, Key Vault secrets, AKS admin kubeconfigs) reach the Mac and outlive the unlock window. az and its extensions run on the Mac, so a tampered one sees what it asks for, but not the token.

## R12: Plugins in one vault are not kept apart

- **What:** a vault is one VM. Every plugin's daemons run in it as root, with one shared home folder and one disk. Network rules belong to the vault: a host any plugin was allowed can be reached by every daemon in the vault, and the plugin and daemon names on a connection are what the daemon says about itself. So a compromised daemon can read the other plugins' sign-ins in that vault and send data to any host the vault may reach.
- **Narrowed by:** the approval for a network rule says the *vault* may reach the address and names the plugin only as the one that asked; a plugin's files are checked against its release before they are used (R8).
- Put credentials that must not meet in different vaults: the VM is the boundary, not the plugin.

## R13: A compromised daemon can stay in an open vault's disk

- **What:** tools and runtime layers are read again at each unlock against the list of files the app kept from their install, outside the vault; files that changed are installed again and files that were added inside an install's folders are removed. Nothing vouches for the rest of the vault's disk: the shared home folder (shell profiles, tool configuration, the sign-ins themselves) and files placed in the tools folder outside any install. A daemon that was compromised once can leave something there that runs again after the next unlock.
- **Narrowed by:** the app's record of each install is kept on the Mac, where nothing in the vault can write; the vault's own helpers (`cryptsetup`, `mke2fs`, `mount`) are started by full path from the initramfs, never from the disk; destroying the vault and signing in again starts clean.
- The record on the Mac is a plain file. It guards against what is in the vault, not against other programs on the Mac.

## R14: Loopback ports while the app is not running, and the git channel

- **What:** tools on the Mac reach a vault through fixed addresses on `127.0.0.1` and Unix sockets. The app binds every port and socket of every installed plugin when it starts and keeps them bound while the vault is locked. While the app is **not running**, a port is free for any program, another account's included, and a tool that connects then talks to that program.
- The git channel is plain HTTP on `127.0.0.1` with a local token in an `X-CV-Token` header. The token is made once, kept in the vault and written into the git config on the Mac; it does not change. A program that holds the port when git connects receives the token with the request, and can use it against the real channel later while the vault is open, as any process running as you already can by reading the git config.
- **Narrowed by:** channels declared with TLS have a listener certificate from the vault's own CA and require a client certificate, so a tool that checks the certificate refuses a program on a taken port; a taken port is reported as an error and never moved silently to another one; a locked vault's port passes nothing to the vault; the local token is not the git host's credential, which stays in the vault.
- **Future work:** TLS for the git channel.

## R15: The throwaway login box's image is checked once

- **What:** the throwaway login box (a short-lived VM with only a browser) boots a kernel, an initramfs and a disk from `~/.cv/loginbox`. They are checked against the release's checksums when the app downloads them, and not again at each start. A process running as you that rewrites them afterwards decides what runs in the box, and so sees what you type there (a provider sign-in, a new token).
- **Narrowed by:** the release must be immutable and every file must match its `SHA256SUMS` before anything is installed; the box gets nothing of a vault; its disk is read-only under a RAM overlay, so nothing from one session reaches the next. Vault images are different: packaged builds boot only the kernel and initramfs whose SHA-256 was linked into the app.
