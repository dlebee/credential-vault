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

## R5: The ECDH result crosses a pipe (milestone 1)

- **What:** `cv-enclave` returns the ECDH shared secret to `cv` over a pipe. Another process running as the user can't read that pipe, but root could.
- **Narrowed by:** the secret only exists after a Touch ID approval, and `cv` wipes it right after use. Planned: move the helper into the signed `cv daemon` so the secret never leaves one process.
