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
