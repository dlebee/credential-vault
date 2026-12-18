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

## Plugin installs

- **The vault never downloads.** Tools are fetched by the engine on the Mac and streamed in over vsock. So no download host (github.com release assets, packages.microsoft.com, dl.k8s.io, files.pythonhosted.org) is ever on a vault's allowlist, and no process inside a vault gets a window to reach them (lab e14 gotcha 2).
- **Pins are in the signed binary.** URL, exact size and SHA-256 for every file are compiled into the engine. A changed file on a publisher's server, a TLS-intercepting proxy with a trusted root, or a truncated download fails the size or SHA-256 check on the Mac, and the vault checks the SHA-256 again before unpacking. Python packages install with `--no-index --require-hashes`. What we trust is the publisher at the time the pin was made.
- **Installs need Touch ID** with the version, size and hosts in the prompt, and are audited. A failed update keeps the old version. A Remove deletes the plugin's sign-in on the encrypted disk.
- **No base image; runtimes are pinned too.** A vault holds only the agent (initramfs) and what its plugins brought. Runtimes (glibc, Python, bash, CA roots, git) are pinned Azure Linux 3 RPMs with URL, size and SHA-256 in the signed engine, downloaded and checked on the Mac like plugin files, and checked again in the vault. RPM scriptlets never run. A vault without the Shell plugin has no shell at all, so a compromised tool there has fewer programs to work with. The Python minor version is an ABI: a runtime update from 3.12 to 3.13 would need az and linode-cli reinstalled.
- **The agent's own trust store.** The git HTTPS proxy, client-go and kubelogin run in the agent's initramfs and trust the roots extracted at build time from the pinned `certs` runtime, not files on the vault's disk that a process in the vault could change.
- **Rule changes cut open connections.** When a rule is removed (a plugin or a cluster removed), the egress proxy closes tunnels already open to hosts no longer allowed, not only new ones.

## Git over HTTPS

- **The token goes only where its entry says.** Each git host entry (a preset or a custom pattern) lists the hosts its token is for; the vault refuses any other host before reading a token, and never sends one entry's token to another entry's host. Patterns can't be a bare wildcard or cover a whole top-level domain. GitHub's LFS storage links are presigned: git-lfs on the Mac follows them directly, without the token.
- The git token stays in the vault. Git on the Mac holds a **local** access token that works only on `127.0.0.1`, only for git smart-HTTP and LFS paths, only for the vault's hosts, and only while the vault is unlocked. Any process running as you can read it from the git config and use it in that window, the same model as the Kubernetes stand-in; it can't reach the REST API, and every repo touched is audited. Keep pushing off for hosts you only read from.
- Nothing on the git path answers 401, so git never asks the Keychain or a credential helper for the local URL.
- The global scope relies on `active.gitconfig` being emptied on lock; a crash leaves it full, which fails fast ("couldn't connect") until the engine starts again and empties it.
- Not yet tested: real github.com LFS uploads (per-action `Authorization` grants would reach git-lfs on the Mac), GUI git clients that ignore `extraHeader` or `insteadOf`.

## AI apps over MCP

See [mcp.md](mcp.md#threats) for the full table.

- **A paired app can only ask.** Every unlock it asks for is a fresh Touch ID on the vault's own key, through the same code as the app's Unlock button. The prompt names the app (from its pairing record, never from the request) and quotes its cleaned reason. Reasons that read like prompt text, or name another paired app, are refused before any prompt.
- **Pairing is yours.** It starts in the app and needs Touch ID. The token goes to a 0600 file the app's launcher reads, never through a tool result, so it never reaches a model's transcript. Only its SHA-256 is stored. Revoke takes effect on the next message and closes open sessions.
- **Read tools share names, not access.** Vault settings, account names (the identity card), context names and filtered activity. Never credentials, tokens, kubeconfig contents, commands or output.
- **The socket** (`~/.cv/run/mcp.sock`, 0600 in a 0700 folder) keeps out other users. Same-user processes can reach it, and can read a token file, so they can ask *as* that app. They still need your touch. Binding pairings to the client's code signature is future work ([known-risks R7](known-risks.md)).
- Prompt fatigue: one MCP prompt at a time, and three no's in a row pause that app for 10 minutes.

## Out of scope

- Physical attacks on the Secure Enclave.
- An attacker who can make the user tap Touch ID on purpose.
- Compromised credentials upstream (a stolen refresh token used from another machine).

## Accepted costs

- If the Touch ID enrollment changes (`.biometryCurrentSet`), the vault's disk can't be recovered. Keep only the recipe for rebuilding a vault, never a copy of the key.
- Every proxied call makes two extra local hops (measured at a few milliseconds).
