# Threat model

## The one rule

Nothing may **use** a vault's credentials without a fresh Touch ID. That covers the owner, root, and any process running as the owner. **Destroying** a vault without Touch ID is allowed.

## Who we defend against

| Attacker | Goal | Defence |
|---|---|---|
| Malware or an AI agent running as the user | Read or copy credentials | Credentials exist only inside the VM. The disk is encrypted with a key only Touch ID releases. The user can't read another process's memory (macOS refuses `task_for_pid` to non-root processes). |
| The same, during an unlock window | Use credentials | Short windows. Tools on the host hold only a stand-in, so the vault's own sign-in does not leave. What it is used for inside the window is not limited or confirmed one by one, and a credential created that way can outlive the window ([known-risks R2, R21](known-risks.md)). |
| A fake Touch ID prompt from another process | Trick the user into approving | **Not fully defended.** The app's own prompts name the vault and the action, and quote any words that aren't the app's. But the Touch ID key is a file any process running as the user can load and prompt with; it is not bound to the app's code signature. See [known-risks R3](known-risks.md). |
| Someone who copies the disk image | Decrypt it offline | The LUKS2 disk key is sealed to the master key, which the unlock methods (a non-exportable Secure Enclave key for Touch ID) or the recovery code open. Without one of those, the image is noise. With the recovery code and a copy of `~/.cv`, it opens anywhere ([known-risks R6](known-risks.md)). |
| Root on the host, vault locked | Use credentials | Disk encrypted, VM not running, so nothing is in memory to read. |
| Root on the host, vault **unlocked** | Read VM memory | **Not fully defended.** See [known-risks.md](known-risks.md). With System Integrity Protection on, hardened processes refuse task ports even to root (documented by Apple, not yet tested here). |
| Kernel-level attacker on the host | Anything | Out of scope. No macOS design protects a running VM from the host kernel. |

## Plugin installs

- **The vault never downloads.** Tools are fetched by the engine on the Mac and streamed in over vsock. So no download host (github.com release assets, packages.microsoft.com, dl.k8s.io, files.pythonhosted.org) is ever on a vault's allowlist, and no process inside a vault gets a window to reach them (lab e14 gotcha 2).
- **Tool versions come from the publisher at install time.** A plugin's manifest gives each tool a version range (or an exact pin). At each install and update the app asks the publisher (dl.k8s.io, GitHub releases, PyPI, Azure Linux 3 packages) for the newest version in the range and its published checksum, and records the exact version, URL and SHA-256 as the plugin's lock. Each file is checked against the lock on the Mac, and the vault checks the SHA-256 again. A source that publishes no checksum is refused. So what we trust is the publisher at the moment of the install or update: a publisher (or whoever controls its release page then) that lists a bad file with a matching checksum is not caught. After that the lock holds: later unlocks resolve nothing, the vault reads its installed files again against the list the app kept from the install, and it removes from its tools and runtimes folders whatever the app's list of installed tools does not name. The vault's agent does that comparing, so it guards against a tool that rewrites files, not against a compromised agent ([known-risks R13](known-risks.md)).
- **Installs need approval** and are audited. The install screen lists the tools, daemons and hosts; the prompt names the plugin, the vault, and the source when it isn't the official repository. An update that asks for anything new shows it before it asks, and its prompt names up to three of the new addresses and counts the rest. A failed update keeps the old version. A Remove deletes the plugin's data folder and, for the official plugins, the sign-in its tool keeps on the encrypted disk: the vault's agent does it after the plugin's own sign-out, whatever that answered. The sign-in files are a fixed list for each official plugin (Azure CLI, GitHub CLI, DigitalOcean, Linode, Kubernetes); for any other plugin only its data folder is deleted, and what its tool wrote in the vault's shared home stays until the vault is destroyed. For Azure CLI that sign-out covers every account az has in the vault; kubelogin's own token cache belongs to Kubernetes' list and stays when only Azure CLI is removed. If the vault is locked, or it fails, the vault's header says so and the next unlock does it before any plugin starts; a Remove that fails and leaves the plugin installed deletes nothing later. The first unlock of each vault after the app update that brought this does a clean-up once: whatever plugins that are not installed left in the vault, sign-ins included, is deleted. That signs out a tool you signed in by hand in the vault's shell when its plugin is not installed. A token that could not be signed out at the provider stays valid there until it expires or you revoke it.
- **No base image; runtimes are pinned too.** A vault holds only the agent (initramfs) and what its plugins brought. Runtimes (glibc, Python, bash, CA roots, git) are pinned Azure Linux 3 RPMs with URL, size and SHA-256 embedded in the app, downloaded and checked on the Mac like plugin files, and checked again in the vault. RPM scriptlets never run. A vault without the Shell plugin has no shell at all, so a compromised tool there has fewer programs to work with. The Python minor version is an ABI: a runtime update from 3.12 to 3.13 would need az and linode-cli reinstalled.
- **The agent's own trust store.** The git HTTPS proxy, client-go and kubelogin run in the agent's initramfs and trust the roots extracted at build time from the pinned `certs` runtime, not files on the vault's disk that a process in the vault could change.
- **Rule changes cut open connections.** When a rule is removed (a plugin or a cluster removed), the egress proxy closes tunnels already open to hosts no longer allowed, not only new ones.

## Git over HTTPS

- **The token goes only where its entry says.** Each git host entry (a preset or a custom pattern) lists the hosts its token is for; the vault refuses any other host before reading a token, and never sends one entry's token to another entry's host. An entry that names a host exactly decides before a wildcard entry that also covers it. A pasted token is bound to the host names it was pasted for, not to the entry's id, and is deleted with the entry. Patterns can't be a bare wildcard or cover a whole top-level domain. GitHub's LFS storage links are presigned: git-lfs on the Mac follows them directly, without the token.
- The git token stays in the vault. Git on the Mac holds a **local** access token that works only on `127.0.0.1`, only for git smart-HTTP and LFS paths, only for the vault's hosts, and only while the vault is unlocked. Any process running as you can read it from the git config and use it in that window, the same model as the Kubernetes stand-in; it can't reach the REST API. The activity log records that the channel was used, not each repository. Keep pushing off for hosts you only read from: that also refuses Git LFS uploads and taking or releasing LFS locks.
- The Git plugin's SSH agent lists and signs with one key only, the one set to sign commits. It does not check what is signed, so a program running as you can use that key for anything it is registered for while the vault is open: do not register it for SSH login. Deleting a key never makes another key start to sign.
- Nothing on the git path answers 401, so git never asks the Keychain or a credential helper for the local URL.
- The global scope relies on `active.gitconfig` being emptied on lock; a crash leaves it full, which fails fast ("couldn't connect") until the engine starts again and empties it.
- Not yet tested: real github.com LFS uploads (per-action grants for a storage host reach git-lfs on the Mac; a credential for the git host itself does not), GUI git clients that ignore `extraHeader` or `insteadOf`.

## AI apps over MCP

See [mcp.md](mcp.md#threats) for the full table.

- **A paired app can only ask.** Every unlock it asks for is a fresh Touch ID on the vault's own key, through the same code as the app's Unlock button. The prompt names the app (from its pairing record, never from the request) and quotes its cleaned reason. An unlock request without a reason is refused, and so are reasons that read like prompt text or name another paired app, before any prompt.
- **Pairing is yours.** It starts in the app and needs Touch ID. The token goes to a 0600 file the app's launcher reads, never through a tool result, so it never reaches a model's transcript. Only its SHA-256 is stored. Revoke takes effect on the next message and closes open sessions.
- **Read tools share names, not access.** Vault settings, account names (the identity card), context names and filtered activity. Activity says which paired app asked for an unlock, and gives the reason only to the app that asked. Never credentials, tokens, kubeconfig contents, commands or output.
- **The socket** (`~/.cv/run/app.sock`, 0600 in a 0700 folder) keeps out other users. Same-user processes can reach it, and can read a token file, so they can ask *as* that app. They still need your touch. Binding pairings to the client's code signature is future work ([known-risks R7](known-risks.md)).
- Prompt fatigue: one prompt at a time for each pairing, and three requests in a row that were not approved pause that pairing for 10 minutes.

## Out of scope

- Physical attacks on the Secure Enclave.
- An attacker who can make the user tap Touch ID on purpose.
- Compromised credentials upstream (a stolen refresh token used from another machine).

## Accepted costs

- If the Touch ID enrollment changes (`.biometryCurrentSet`), the Touch ID key stops working. The vaults open again only through another method in the unlock rule or the recovery code.
- Every proxied call makes two extra local hops (measured at a few milliseconds).
