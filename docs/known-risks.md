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
- **Narrowed by:** every unlock still needs your touch, and the prompt quotes the reason. The app shows its own "Claude is trying to unlock…" line. Only one prompt shows at a time, and three no's in a row pause the app. The audit records the client's own `clientInfo` and the peer pid. Revoke is instant.
- **Future work:** at pairing, record the code signature of the launcher's parent process and refuse sessions from another parent (lab needed: Claude Code can run under node or wrappers).

## R8: `pairs.json` has no integrity protection

- **What:** `~/.cv/mcp/pairs.json` is protected by file mode only. A same-user process could add a pairing of its own (a hash of a token it chose) or rename one, without Touch ID.
- **Narrowed by:** only SHA-256 hashes of tokens are stored, so reading the file gives no token. A pairing added this way can still only *ask*, and every unlock prompt needs your touch. The audit has no `mcp.pair` entry for it, and Settings lists it.
- **Future work:** a MAC over the records with a key in the data-protection Keychain, limited to the signed helper's access group. Ad hoc dev builds complicate the access group.

## R9: The identity card is readable while locked

- **What:** `~/.cv/vaults/<v>/identity.json` holds account names and emails (GitHub login, Azure user plus subscription and tenant names, DigitalOcean and Linode emails, context names, git hosts). It must be readable while the vault is locked, so it isn't encrypted. Any process running as you can read it, as it can `vault.json`, and every paired app gets it through the tools.
- **Narrowed by:** names only, never tokens or tenant and subscription IDs; 0600; cleared on sign-out detection and plugin removal; removed with the vault.

## R10: gh in Terminal runs as any same-user process

- **What:** while a vault with the GitHub CLI is open and "gh in Terminal" is on, any process running as you can run `~/.cv/bin/gh` (or dial `~/.cv/run/exec.sock`) and use the vault's GitHub sign-in, e.g. `gh api` with any endpoint the token allows. That's the same model as the stand-in kubeconfig and the git route: the unlock window is the consent.
- **Narrowed by:** a locked vault refuses; changing the sign-in needs a fresh touch; commands that print the token are refused and token shapes are hidden in the output; the Mac can't inject `GH_TOKEN`, a pager, an editor or another host; every run is audited with the peer process. The deny list parses arguments and isn't a boundary on its own: gh aliases made earlier in the vault's Shell tab still expand inside the vault.
- **Future work:** a per-run fresh touch as an option; refuse gh aliases inside the vault when streamed.

