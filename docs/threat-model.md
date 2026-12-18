# Threat model

## The one rule

Nothing may **use** a vault's credentials without a fresh Touch ID. That covers the owner, root, and any process running as the owner. **Destroying** a vault without Touch ID is allowed.

## Who we defend against

| Attacker | Goal | Defence |
|---|---|---|
| Malware or an AI agent running as the user | Read or copy credentials | Credentials exist only inside the VM. The disk is encrypted with a key only Touch ID releases. The user can't read another process's memory (macOS refuses `task_for_pid` to non-root processes). |
| The same, during an unlock window | Use credentials | Short windows. Sensitive requests need step-up approval. Providers refuse anything that would print a raw secret. Optionally, the runner checks the calling process's code signature. |
| A fake Touch ID prompt from another process | Trick the user into approving | The prompt shows the vault name and the request. Binding the Secure Enclave key to the runner's code signature (keychain access group) means only the runner can use it. |
| Someone who copies the disk image | Decrypt it offline | LUKS2 key wrapped to a non-exportable Secure Enclave key. Without this Mac's Secure Enclave and the user's finger, the image is noise. |
| Root on the host, vault locked | Use credentials | Disk encrypted, VM not running, so nothing is in memory to read. |
| Root on the host, vault **unlocked** | Read VM memory | **Not fully defended.** See [known-risks.md](known-risks.md). With System Integrity Protection on, hardened processes refuse task ports even to root (documented by Apple, not yet tested here). |
| Kernel-level attacker on the host | Anything | Out of scope. No macOS design protects a running VM from the host kernel. |

## Out of scope

- Physical attacks on the Secure Enclave.
- An attacker who can make the user tap Touch ID on purpose.
- Compromised credentials upstream (a stolen refresh token used from another machine).

## Accepted costs

- If the Touch ID enrollment changes (`.biometryCurrentSet`), the vault's disk can't be recovered. Keep only the recipe for rebuilding a vault, never a copy of the key.
- Every proxied call makes two extra local hops (measured at a few milliseconds).
