# Providers

A provider (shown in the app as a **plugin**) handles one kind of credential. The supported providers are built into `cv` and the vault agent. Their **tools** are not in the vault image: adding a plugin downloads its pinned tools on the Mac, checks them, and installs them onto the vault's encrypted disk (see [architecture.md](architecture.md#plugin-tools-downloaded-on-the-mac-installed-per-vault)). A new vault starts with no plugins, no tools and no network rules. A format for third-party plugins is still being discussed (lab e15) and isn't built.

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
| `kube-context` | Real kubeconfigs, one stored per context. The only auth plugin run is `kubelogin get-token` for an AKS address, with arguments the plugin builds itself; any other sign-in command is refused at import. Plus a reverse proxy that supports upgrades | A kubeconfig per context: `server: http://127.0.0.1:<port>/clusters/<name>`, no credentials | The proxy adds fresh tokens, checks upstream TLS, supports exec/attach/port-forward (SPDY and WebSocket), `logs -f` and watch, and drops incoming `Authorization` and `Impersonate-*` headers |
| `azure-cli` | `az` and its login cache (device-code login done once, inside) | Your own `az` with placeholder tokens, through the vault's proxy (off by default) | The proxy adds the token only for Microsoft's own hosts, see [the plugin's README](../plugins/azure-cli/README.md#az-on-the-mac) |

## One vault, several providers

Providers that depend on each other live in the **same** vault, with no bridging between vaults. For example, AKS kubeconfigs get their tokens through kubelogin, which uses the Azure CLI login. So `azure-cli` and `kube-context` go in one vault: Azure refreshes the token inside the VM, and the Mac never sees it.

Stand-in contexts stay in sync with the vault. When a context is added inside the vault, its `cv/<vault>/<context>` stand-in appears in `~/.kube/config`, and when one is removed, its stand-in goes too.

## Plugins today

| Plugin | Tools installed in the vault (runtimes) | Network rules | Sign-in | Clusters |
|---|---|---|---|---|
| Shell | bash, coreutils, ps, which, tar, less, vi, jq (libc, shell); extra: git (git) | none | | |
| Azure CLI | az 2.94.1 (RPM), kubelogin 0.2.22 (libc, python, certs) | login.microsoftonline.com, management.azure.com, graph.microsoft.com | `az login --use-device-code` from its tab | AKS in every subscription |
| Kubernetes | kubectl 1.38.0 (certs) | each cluster's exact address, approved with Touch ID | from the cloud plugins, or an imported kubeconfig | Add clusters picker, Import, Remove |
| GitHub CLI | gh 2.108.0 (certs) | github.com, api.github.com | device code from its tab | |
| Git | nothing | the hosts of each git host entry (GitHub, GitLab, Bitbucket, Azure DevOps or a custom pattern) | SSH keys made in the vault; HTTPS token from GitHub CLI's sign-in (GitHub) or `cv-git-token <key>` in the Shell | |
| DigitalOcean | doctl 2.19.0 (certs) | api.digitalocean.com | `doctl auth init` in the vault's Shell (add the Shell plugin) | DOKS |
| Linode | linode-cli 5.71.0, 20 hashed wheels (libc, python, certs) | api.linode.com | `linode-cli configure --token` in the vault's Shell (no device code; add the Shell plugin) | LKE |

**Linode.** Its tab shows the account (`linode-cli account view`) or the instructions above. The cluster picker lists LKE clusters with `linode-cli lke clusters-list`; adding one runs `linode-cli lke kubeconfig-view <id>`, `base64 -d` and a `kubectl` merge into `/root/.kube/config`, all inside the vault in one script, so the kubeconfig (it holds the cluster's token) never reaches the output. LKE API servers are `<id>.<region>.linodelke.net`, two labels under the domain, so a wildcard would cover every customer's cluster: each cluster's exact host is approved with Touch ID instead. Commands that print a credential are refused for the app: `lke kubeconfig-view`, `get-kubeconfig`, `profile token-create`, `account client-create` and `client-reset-secret`, `object-storage keys-create`, `profile tfa-enable`, database `*-creds*`/`*credentials*` commands, and `configure` (interactive: use the shell).

**Removing a cluster** deletes its context (and its cluster and user entries when nothing else uses them) and drops its approved address when no other cluster in the kubeconfig uses that address.

## Later

Azure Key Vault secrets, AWS profiles, database credentials, and a plugin format for third parties (lab e15, to be discussed).
