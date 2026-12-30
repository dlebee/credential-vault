# Providers

A provider (shown in the app as a **plugin**) handles one kind of credential. The supported providers are built into `cv` and the vault agent. Their **tools** are not in the vault image: adding a plugin downloads its pinned tools on the Mac, checks them, and installs them onto the vault's encrypted disk (see [architecture.md](architecture.md#plugin-tools-downloaded-on-the-mac-installed-per-vault)). A new vault starts with no plugins, no tools and no network rules. A format for third-party plugins is still being discussed (lab e15) and isn't built.

## Making them easy to use

- **Kubernetes:** `cv kube use prod` adds stand-in contexts named `cv/prod/<context>` to your normal `~/.kube/config`, with no credentials in them. After that, plain `kubectl --context cv/prod/prod-eastus …`, `kubectl config use-context`, k9s and Lens all work as usual. If the vault is locked, the request fails with a clear "run `cv unlock prod`" message, or it triggers the Touch ID prompt directly if you've turned that on.
- **Azure CLI:** `cv shell-init` (added to `~/.zshrc`) defines an `az` function that runs `az` inside your default Azure vault, so you keep typing `az group list`. Use `cv run <vault> -- az …` to pick another vault.

Each provider lives in `src/providers/<name>/` and has:

- **guest part:** installs its tools in the vault, holds the credential, and serves requests;
- **host part (optional):** the stand-in the user's own tools see.

Requests are not sorted into reads, writes and secret reads, and no command is refused for what it prints: inside the window the sign-in can do what its account allows ([known-risks R2, R21](known-risks.md)).

## First providers

| Provider | Inside the vault | What the host sees | Notes |
|---|---|---|---|
| `kube-context` | Real kubeconfigs, one stored per context. The plugin runs no sign-in command itself: a kubeconfig's `exec` entry is handed, as data, to the plugin in the vault that signs in for that cloud (Azure CLI for `kubelogin get-token` and an AKS address, run with arguments it builds itself), and a sign-in command no plugin in the vault claims is refused at import. Importing a kubeconfig stores the contexts the vault can use and lists the others with the reason. A kubeconfig with `insecure-skip-tls-verify: true` is used only after its address was approved in a prompt that says the server's certificate is not checked; when the address is already allowed and nothing can ask, the cluster is not added. Plus a reverse proxy that supports upgrades | A kubeconfig per context: `server: http://127.0.0.1:<port>/clusters/<name>`, no credentials | The proxy adds fresh tokens, checks upstream TLS, supports exec/attach/port-forward (SPDY and WebSocket), `logs -f` and watch, and drops incoming `Authorization` and `Impersonate-*` headers. It passes on only the methods the Kubernetes API uses, joins an upgrade only after the cluster answers 101, and does not pass back a redirect that leaves the cluster or an answer that holds the token it added (headers, and uncompressed JSON or text bodies of up to 64 KiB; longer and streamed answers such as watches and logs are passed on as they come). When a kubeconfig names a certificate authority, only that authority is trusted for the cluster. A kubeconfig with `insecure-skip-tls-verify: true` is used as written: that cluster's server is not checked, and the approval for adding it starts with "Server certificate NOT checked" |
| `azure-cli` | `az` and its login cache (device-code login done once, inside) | Your own `az` with placeholder tokens, through the vault's proxy (off by default) | The proxy adds the token only for Microsoft's own hosts, see [the plugin's README](../plugins/azure-cli/README.md#az-on-the-mac) |

## One vault, several providers

Providers that depend on each other live in the **same** vault, with no bridging between vaults. For example, AKS kubeconfigs get their tokens through kubelogin, which uses the Azure CLI login. The Kubernetes plugin asks the Azure CLI plugin for that token, and the Azure CLI plugin runs kubelogin. So `azure-cli` and `kube-context` go in one vault: the token is fetched and refreshed inside the VM, and the Mac never sees it. A vault that holds an AKS cluster without the Azure CLI plugin answers that no plugin in it can sign in for that cluster.

Stand-in contexts stay in sync with the vault. When a context is added inside the vault, its `cv/<vault>/<context>` stand-in appears in `~/.kube/config`, and when one is removed, its stand-in goes too.

## Plugins today

| Plugin | Tools installed in the vault (runtimes) | Network rules | Sign-in | Clusters |
|---|---|---|---|---|
| Shell | bash, coreutils, ps, which, tar, less, vi, jq (libc, shell); extra: git (git) | none | | |
| Azure CLI | az 2.94.1 (RPM), kubelogin 0.2.22 (libc, shell, python, certs) | login.microsoftonline.com, management.azure.com, graph.microsoft.com | `az login --use-device-code` from its tab | AKS in every subscription |
| Kubernetes | kubectl 1.38.0 (certs) | each cluster's exact address, approved with Touch ID | from the cloud plugins, or an imported kubeconfig | Add clusters picker, Import, Remove |
| GitHub CLI | gh 2.108.0 (certs) | github.com, api.github.com | device code from its tab | |
| Git | nothing | the hosts of each git host entry (GitHub, GitLab, Bitbucket, Azure DevOps or a custom pattern) | SSH keys made in the vault; HTTPS token from GitHub CLI's sign-in (GitHub) or `cv-git-token <key>` in the Shell | |
| DigitalOcean | doctl 2.19.0 (certs) | api.digitalocean.com | `doctl auth init` in the vault's Shell (add the Shell plugin) | DOKS |
| Linode | linode-cli 5.71.0, 20 hashed wheels (libc, python, certs) | api.linode.com | an API token typed into the app's own prompt from its tab (no device code) | LKE |
| SSH | nothing; `ssh`, `git` and `scp` stay on the computer | none | an SSH key pasted into the app's own prompt, or one made in the vault | |
| Kevaso | kvo 0.1 (certs), for the vault's Shell | each cluster's exact address, approved with Touch ID; an IPv4 address is possible | the `kvo login` line and a one-time invite code, typed into the app's own prompt | |
| Kevaso Admin | kvoadm 0.1 (certs), for the vault's Shell | as for Kevaso | one SSH login to a control plane, with a key of the SSH plugin in the same vault | |

**Linode.** Its tab shows the account (`linode-cli account view`) or a **Sign in with a token…** button: the app asks for the token in its own prompt and hands it to the plugin's daemon in the vault, which stores it for `linode-cli`; the tab's page never sees it. The Kubernetes plugin's cluster picker gets the LKE clusters from the Linode daemon (`v1/cluster-list`), and adding one asks that daemon for the cluster's kubeconfig (`v1/kubeconfig`, from `linode-cli lke kubeconfig-view <id>`): a call between the two plugins inside the vault, declared in both manifests, so the kubeconfig (it holds the cluster's token) never reaches the Mac. The Kubernetes plugin stores it like any other cluster. A token without the `lke` scope signs in for everything else and lists no clusters. LKE API servers are `<id>.<region>.linodelke.net`, two labels under the domain, so a wildcard would cover every customer's cluster: each cluster's exact host is approved with Touch ID instead. The app runs only the commands its tab needs; nothing on the Mac can send others to `linode-cli`.

**SSH.** The vault is an SSH agent for the servers chosen in its tab: the private keys stay in it, and `ssh` on the computer asks it to sign a login. It signs logins and nothing else, and nothing for a server that asks through agent forwarding. Any other agent, and every server that was not chosen, is left as it was. See `plugins/ssh/README.md`.

**Kevaso.** The vault signs in to a cluster the way `kvo login` does, without a browser: it takes the cluster's CA only with the fingerprint in the line, and trusts nothing else for it. Its switch gives kvo a proxied context per cluster, in a file of the app's own (`~/.kevaso/config.d/credential-vault-VAULT-kevaso.yaml`): the vault's socket and no credential. It takes an administrator only when you choose that role with Kevaso Admin in the same vault; an administrator's invite that is pasted is refused. kvo in the vault's Shell uses the same sign-ins through a socket inside the vault, whatever the switch says. See `plugins/kevaso/README.md`.

**Kevaso Admin.** For administrators, and for nobody else. It logs in to a control plane once over SSH, after an approval that shows the server's key, and the SSH plugin of the same vault signs that login. There it invites an administrator of the vault's own and signs in as them; no code is shown or typed. Its switch sends `kvoadm` in one cluster's folder through the vault, with a file of the app's own (`~/.kevaso/clusters.d/credential-vault-VAULT.yaml`), and goes off each time the vault locks. kvoadm in the vault's Shell uses the same sign-ins and needs no switch. What kvoadm itself does over SSH does not go through the vault. With the Kevaso plugin in the same vault it can also make the invite Kevaso signs in with, for a plain user, after one approval; the code stays in the vault. See `plugins/kevaso-admin/README.md`.

**Removing a cluster** deletes its context (and its cluster and user entries when nothing else uses them) and drops its approved address when no other cluster in the kubeconfig uses that address.

## Later

Azure Key Vault secrets, AWS profiles, database credentials, and a plugin format for third parties (lab e15, to be discussed).
