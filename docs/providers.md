# Providers

A provider handles one kind of credential. The supported providers are **built into** `cv` and the vault agent, with no separate downloads. They implement a common Go interface, so downloadable third-party plugins can be added later without changing the core.

## Making them easy to use

- **Kubernetes:** `cv kube use prod` adds stand-in contexts named `cv/prod/<context>` to your normal `~/.kube/config`, with no credentials in them. After that, plain `kubectl --context cv/prod/prod-eastus …`, `kubectl config use-context`, k9s and Lens all work as usual. If the vault is locked, the request fails with a clear "run `cv unlock prod`" message, or it triggers the Touch ID prompt directly if you've turned that on.
- **Azure CLI:** `cv shell-init` (added to `~/.zshrc`) defines an `az` function that runs `az` inside your default Azure vault, so you keep typing `az group list`. Use `cv run <vault> -- az …` to pick another vault.

Each provider lives in `src/providers/<name>/` and has:

- **guest part:** installs its tools in the vault, holds the credential, and serves requests;
- **host part (optional):** the stand-in the user's own tools see;
- **policy:** which requests count as read, write or secret-reading, for step-up approvals;
- **deny list:** commands that would print a raw secret and are always refused.

## First providers

| Provider | Inside the vault | What the host sees | Notes |
|---|---|---|---|
| `kube-context` | Real kubeconfigs and their auth plugins (for example kubelogin), plus a reverse proxy that supports upgrades | A kubeconfig per context: `server: http://127.0.0.1:<port>/clusters/<name>`, no credentials | The proxy adds fresh tokens, checks upstream TLS, supports exec/attach/port-forward (SPDY and WebSocket), `logs -f` and watch, and drops incoming `Authorization` and `Impersonate-*` headers |
| `azure-cli` | `az` and its login cache (device-code login done once, inside) | `cv run <vault> -- az …` | Raw token commands denied. An ARM proxy for the host's `az` is possible but brittle, so not planned |

## One vault, several providers

Providers that depend on each other live in the **same** vault, with no bridging between vaults. For example, AKS kubeconfigs get their tokens through kubelogin, which uses the Azure CLI login. So `azure-cli` and `kube-context` go in one vault: Azure refreshes the token inside the VM, and the Mac never sees it.

Stand-in contexts stay in sync with the vault. When a context is added inside the vault, its `cv/<vault>/<context>` stand-in appears in `~/.kube/config`, and when one is removed, its stand-in goes too.

## Later

Plugins come after the core works. Candidates: Git (HTTPS credentials and an SSH agent), GitHub CLI, Azure Key Vault secrets, AWS profiles, database credentials.
