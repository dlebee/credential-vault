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

## R3: Lookalike Touch ID prompts

- **What:** any same-user process holding a vault's Secure Enclave handle can show its own Touch ID prompt with a misleading reason.
- **Narrowed by:** binding the key to the runner's code signature (keychain access group, needs Team ID signing), and showing the vault name in every prompt.

## R4: Secrets leaking through output

- **What:** a command run inside a vault prints a secret, for example a token, `--debug` output or `config view --raw`, and the output goes back to the host.
- **Narrowed by:** per-provider deny lists, redaction of known token formats in output, and no interactive shell into a vault.

## R5: Root can read the cv process's memory

- **What:** after a Touch ID approval, the ECDH result and the disk key sit briefly in the memory of the `cv` process. Root can read any process's memory. (Earlier builds also passed the result through a pipe from a helper process. That is gone: the Swift code is now linked into `cv`.)
- **Narrowed by:** the secret exists only after a Touch ID approval, and it's wiped right after use. Signing `cv` with the hardened runtime stops non-root debuggers and code injection. Beyond that, root on the Mac is treated as game over, as R1 says.

## R6: The recovery phrase skips Touch ID

- **What:** anyone with the 12-word recovery phrase *and* this Mac's `~/.cv` files can open every vault without Touch ID. There's one phrase per Mac, not one per vault: vaults keep tools apart from each other, they don't give each tool a different level of protection.
- **Narrowed by:**
  - 128 random bits plus a checksum, stretched with Argon2id (~0.5 s per try);
  - shown once, never stored, and only its public key is kept;
  - read from a hidden prompt, never from the command line;
  - every recovery attempt is audited.
- Keep the phrase off the Mac. Losing a vault only means signing in again.

## R7: A paired app's token is usable by any same-user process

- **What:** the MCP token sits in `~/.cv/mcp/<app>.token` (0600). Any process running as you can read it, connect to `~/.cv/run/mcp.sock` and ask to unlock *as that app*, so the prompt would say "because Claude asked". Pairings aren't yet bound to the client's code signature (Claude.app's team ID, or the Claude Code binary), so the engine can't tell the real client from a copy of its token.
- **Narrowed by:** every unlock still needs your touch, and the prompt quotes the reason. The app shows its own "Claude is trying to unlock…" line. Each paired app has one prompt at a time, and three no's in a row pause it for 10 minutes. The audit records each connection with the client's own `clientInfo` and the peer pid, and each call. Revoke is instant.
- **Future work:** at pairing, record the code signature of the launcher's parent process and refuse sessions from another parent (lab needed: Claude Code can run under node or wrappers).

## R8: Data files are authenticated only from the first Touch ID on

The files under `~/.cv` that decide what a vault may do carry a MAC (`core/statemac`): each installed plugin's record with the SHA-256 of every file in its folder (`plugin.wasm`, the daemons, `cvplugin.yaml`, `SHA256SUMS`, `tools.lock`), the rules file, each vault's unlock window and shells switch, the publisher record, each MCP pairing, MCP being on, and the development-folder switch. A file that doesn't match is refused (not used, a `state.refused` audit entry, a clear error), never reset. Settings, Recovery, **Trust changed files** re-MACs everything as it is, after Touch ID, and is audited as `state.trusted`. Independently, `plugin.wasm` and each daemon are compared with the release's `SHA256SUMS` and the asset digests in the installed `cvplugin.yaml` every time they're read.

The MAC key is derived (HKDF, its own label) from the master key, which only a Touch ID approval unwraps. No other anchor works for both ad hoc and Developer ID builds: a keychain access group can't be used (ad hoc builds die with the entitlement, and `check-entitlements.sh` refuses it), the data-protection keychain needs an application identifier ad hoc builds don't have, a legacy-keychain ACL names the ad hoc build's changing hash (a password prompt after every rebuild), and a Secure Enclave key without biometry, like the sealer's, is a handle in a file that any process of the user can use (see R3).

What's left:

- **Before the first Touch ID after the app starts, files can be read but not checked.** The key exists only in the app's memory, from the first approval (unlock, create, setup, or any approval while it's missing) until the app quits. Until then the app shows what it finds, and checks it again before it decides anything: an unlock checks the vault's settings, rules and installed list right after Touch ID and before the VM starts; each plugin file is checked as it's read; installing from a folder checks the switch first. So until that first touch a forged pairing or a forged "MCP on" can list vault names and activity through MCP (both readable from `~/.cv` anyway, R9) and show an unlock prompt naming itself (R7); the unlock is refused right after the touch, before the vault starts, and the forged files are refused from then on.
- **Changing something while everything is locked, right after the app starts, may ask Touch ID once more** (for example blocking a rule): the change needs the key to be MACed.
- **Old versions can be put back.** A MAC proves the app wrote a file, not that it's the latest one. A process that kept an earlier copy of a file (with its MAC) can restore it: a rule you later blocked, a pairing you revoked, MCP or shells you turned off, a plugin version you updated away from. Nothing on disk can tell the copies apart without a counter kept somewhere other processes can't write.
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
