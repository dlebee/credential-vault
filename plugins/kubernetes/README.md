# Kubernetes plugin

First-party plugin for kubectl and cluster credentials. It is built and installed like an external plugin: `cvplugin.yaml`, `plugin.wasm`, and the `kubed` daemon. Cluster tokens stay in the vault. The Mac kubeconfig points at a TLS channel and carries no cluster secret.

## Layout

```
plugins/kubernetes/
├── cvplugin.yaml
├── Makefile
├── wasm/           plugin.wasm (Go, wasip1, Extism ABI)
├── kubed/          daemon
├── testdata/standin  fake kubectl / az / doctl / linode-cli for tests
└── dist/           release folder written by make
```

The module is `github.com/dlebee/credential-vault/plugins/kubernetes` with a replace to `../..`. `plugin.wasm` uses `github.com/extism/go-pdk` v1.1.3, the same kit as Hello.

## What it does

`kubed` is a reverse proxy inside the vault. The app opens the `kubectl` channel on `127.0.0.1` with TLS and a client certificate. The exported kubeconfig sets each context server to that channel plus `/<cluster>`. `kubed` strips `Authorization`, `Proxy-Authorization`, and `Impersonate-*` from the Mac request, adds the credentials stored in the vault, and forwards to the real API. HTTP/1.1 upgrades (WebSocket and SPDY) are passed through so exec, attach, and port-forward work; watch and `logs -f` are ordinary streamed answers.

Every cluster of a vault is a path on the same channel address, and a cluster's credentials are added to whatever arrives under its path. So `kubed` checks each request and each answer:

- **Methods.** Only `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` are passed on. Anything else (`TRACE`, `CONNECT`) answers 405 before the cluster's credentials are read.
- **Redirects.** A 3xx answer is passed back only when its `Location` stays in the same cluster: the scheme, host and port of the cluster's stored address, under its base path. It is rewritten to `/<cluster>/...` so the caller's next request reaches the same cluster (the API server's own redirects, such as a proxy path that needs its last slash, work this way). A `Location` at any other address, the channel's own included, answers 502 `the cluster's answer was refused: it redirects to an address outside this cluster`. A cluster cannot send kubectl to another cluster's path.
- **Upgrades.** The two sides are joined only after the cluster answers `101`. Any other answer is returned as a normal one and the connection is closed, so nothing written after the request reaches the cluster without its headers being stripped.
- **The token.** An answer whose headers hold the bearer token `kubed` added answers 502 `the cluster's answer was refused: it contains the sign-in token the vault keeps for this cluster`. So does a JSON, YAML or text body of at most 64 KiB with a known length and no content encoding. Longer answers, streams (watch, logs), compressed and binary bodies are passed on unread. Tokens shorter than 16 characters are not looked for.

**Add clusters** lists clusters from the other cloud tools in the same vault:

- `az account list` and `az aks list`, then `az aks get-credentials`
- `doctl kubernetes cluster list` and `doctl kubernetes cluster kubeconfig save`
- `linode-cli lke clusters-list` and `linode-cli lke kubeconfig-view`

The picker groups by where the cluster lives. Group select-all is a button per group. Credentials are written `0600` under `CV_DATA_DIR` and are never exported. Each cluster API host is requested with `askHost` (dynamic rules, Touch ID per cluster). **Import kubeconfig** adds clusters from a file pick. **Remove** drops the selected rows.

Two clusters that share a name (for example `aks-prod` in two Azure subscriptions) get unique stored names (`aks-prod`, `aks-prod-2`). Names are sanitised so `/` cannot become a second path segment on the channel. A name made only of dots (`.`, `..`) is refused at import and add (`a cluster name cannot be only dots: give it another name`): a client reads it as a step in the path, not as a name. A cluster stored under such a name by an earlier version is not served (404) and can be removed.

**k9s** is an optional tool (`github:derailed/k9s`, checked against the release's `checksums.sha256`). The Use tab shows **Add k9s** until it is installed; the click asks Touch ID through `addTool`, and then the tab says to run `k9s` in the vault shell and offers **Remove k9s**, which takes it out of the vault through `removeTool` (Touch ID); kubectl and clusters stay. k9s reads the merged `~/.kube/config` kubed writes in the vault, so it sees the same clusters as kubectl. `status` reports `k9s: true` once it is on the path.

The only exec credential `kubed` runs is `kubelogin get-token` for AKS, when kubelogin is installed (optional Azure CLI tool). A kubeconfig can come from someone else, so its `exec` entry is never run as written:

- the command's name must be `kubelogin` and its first argument `get-token`; any other command (a shell, `az`, another cloud's helper) is refused;
- `kubed` reads only `--login`, `--server-id`, `--client-id`, `--tenant-id` and `--environment` (and `-l`, `-t`, `-e`). Any other option refuses the file, and the message names the option;
- `--server-id` must be the AKS server application `6dae42f8-4368-4678-94ff-3960e28e3630` (the same in every Azure cloud), tenant and client must be GUIDs, and the environment one of the cloud names kubelogin knows;
- `--login` must be `azurecli` or `devicecode` (what `az aks get-credentials` writes). Both run as `azurecli`: the vault has az's sign-in and nobody can answer a device code from inside it;
- the cluster's `server` must be an AKS API server address: `https`, port 443 or none, and a host name under `.azmk8s.io` (Azure public, private clusters included), `.cx.aks.containerservice.azure.us` (Azure US Government) or `.cx.prod.service.azk8s.cn` (Azure China), matched on a whole label. The Azure sign-in is a token any AKS cluster of that person would take, so it is never sent to another address. A file that asks for it with another address is refused: `this kubeconfig asks for an Azure sign-in, but its address is not an AKS address`;
- `kubed` builds the arguments itself from those checked values and runs `kubelogin` by name with its own environment. The file's argument list, command path and `env` are not used.

The check runs when a cluster is added or a kubeconfig imported (a refused file stores nothing) and again before every run. A cluster stored by 0.14.0 with another command answers `this cluster's sign-in command is not supported: remove it and add it again` and runs nothing. One stored with a kubelogin sign-in and an address that is not AKS answers `this cluster asks for an Azure sign-in, but its address is not an AKS address: remove it`, and runs nothing either. The status line says when kubelogin is missing. Exec tokens are cached until `status.expirationTimestamp` is close, and a cached token is dropped when the cluster answers 401 or the cluster is removed. A cached token belongs to the cluster it was fetched for (its name, address, certificate authority and sign-in entry): a cluster that later takes the same name runs its own sign-in.

**Import kubeconfig** reads the file as YAML and stores one cluster per context, each with the cluster and the user that context names and nothing from the others. A context whose cluster or user is not in the file refuses the whole file and the message names the context. A file with no contexts is taken only when it has one cluster and at most one user. What is stored for a cluster, and what goes into the vault's own `~/.kube/config`, is written from the fields `kubed` read (server, CA, skip-verify, token, client certificate and key, the kubelogin entry above), not copied from the file: `auth-provider`, `tokenFile`, `proxy-url`, certificate paths and a raw `exec` do not reach kubectl in the vault's shell.

Exports:

- `kube/{{vault}}.config` — contexts named `<vault>/<cluster>`, server = channel address, client cert/key/CA from `start`
- `kube/config` — made by the app (`core/engine/kubemerge.go`) from the vaults whose file starts with `# cv-shared: open`. Each vault's file starts with that line: `open` while the vault is unlocked and its switch (**List <vault> in the shared kubeconfig while unlocked**, Use tab, kept in the plugin store) is on, `locked` once `stop` rewrites it at lock (the engine applies exports written in `stop`), `off` while the switch is off. The vault's own file always keeps its clusters; files without the line count as open. The app reads each vault's file, checks it and writes its entries out again: a vault's file may name only that vault's own port and certificate files, and every cluster, context and user in it is called `<vault>/<name>`, each name once, so one vault's contexts cannot take the place of another's. A file that breaks this is refused; if one is on disk anyway, that vault alone is left out of the shared file. The current context is that of the first vault by name. `plugin.wasm` still has a `merge` for earlier versions of the app, which call it; this one does not. The engine scenario installs the real `dist/` and checks that the shared file has both vaults' contexts and is what `merge` makes of the same files.
- **kubectl on this Mac uses the shared kubeconfig** (Use tab, one switch for the whole Mac): the app, not `plugin.wasm`, makes `~/.kube/config` a link to `kube/config` through the `macHookup` host call. Turning it on asks for Touch ID in the app's own prompt, naming the plugin and kubectl on this Mac; turning it off asks nothing. Your own `~/.kube/config` is renamed to `~/.kube/config.credential-vault-original`, never written, and a copy is kept in `<root>/kube-hookup/backup`; off removes the link and renames your file back unchanged. If something else replaced `~/.kube/config` while it was on, off leaves that alone and the switch stays disabled until you put your file back. Removing Kubernetes from its last vault, or destroying that vault, turns it off. A `KUBECONFIG` set in your shell still wins over `~/.kube/config`.

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | kubectl version, kubelogin and k9s presence, cluster count, status text |
| `listClusters` | stored clusters without credentials |
| `discover` | starts a job, returns `{started:true}`; notifies `discoverDone` |
| `addClusters` | `{ids}` starts a job, returns `{started:true}`; notifies `addDone` with `{added:[{name,host}]}` |
| `importKubeconfig` | `{contentBase64, name}` starts a job; notifies `importDone` |
| `jobStatus` | `{busy, kind, error, result}` for the last slow job |
| `removeClusters` | `{names}` deletes credentials and metadata |
| `exportConfig` | kubeconfig for the Mac channel; no cluster tokens |

Slow methods return at once. The daemon writes a JSON-RPC notification (no id) when the job finishes. The engine delivers that as `ui` `{kind:"notify"}` and redraws the tab.

The kubectl channel is `CV_CHANNEL_KUBECTL_SOCKET`. State lives in `CV_DATA_DIR`. Outbound HTTPS uses `HTTPS_PROXY`. Temporary kubeconfig files from the cloud CLIs are created under `CV_DATA_DIR`.

## Screen states

- Home: status, cluster table, Add clusters, Import kubeconfig, Remove, KUBECONFIG copy line (matches `DVault` and `kubernetes.json`)
- Add: grouped picker, select all / clear / per-group select, submit with one approval by the person's unlock method; the button sets `approval` and the app names the method (matches `DK8sAdd`)
- Busy: progress while discover, add, or import runs. The `ui` call returns this tree immediately; a later notify (or `jobStatus` on open) moves to the result.
- Warning / error: kubectl missing, or kubelogin missing when an AKS cluster needs it

## Manifest

Copied from `docs/rewrite/samples/manifests/kubernetes.cvplugin.yaml` with author `credential-vault`, both linux daemon assets, description, and license. No secret channel: this plugin does not take a typed token. Imported kubeconfig bytes travel in the `filePick` event because that is how the component set delivers a file; they are forwarded to `kubed` and never shown in a view or log.

Network rules: each cluster's address is dynamic (approved per cluster). To find
clusters, kubed runs `az`, `doctl` and `linode-cli` itself, so the plugin also lists
their API hosts as static rules: `login.microsoftonline.com`, `management.azure.com`,
`api.digitalocean.com` and `api.linode.com` (port 443). The owner chose this over
asking the cloud plugins' daemons, so the Network tab credits these calls to
Kubernetes. Sign-in itself still belongs to the Azure CLI, DigitalOcean and Linode
plugins.

## Tests

```
cd plugins/kubernetes
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon tests use unix sockets in `t.TempDir()`, a fake `Runner`, and `httptest` TLS upstreams (forward, strip forged headers, watch, mid-stream close, 401, kubelogin exec tokens, token refresh, name collisions, LastUsed debounce, files with several contexts, refused exec commands, refused methods, redirects, upgrades with and without a 101, answers that hold the token, the kubeconfig CA as the only trusted one, the token cache across remove and re-add).
- The daemon tests share one local CONNECT proxy (`upstream_test.go`, set as `HTTPS_PROXY` for the package): a test routes a name to a listener, so kubelogin tests reach their `httptest` upstream under an AKS address. A fakes-tagged daemon test routes the `core/fakes/internet` AKS host the same way. kubelogin and token-refresh tests keep `httptest` because they need to count exec runs and inject `expirationTimestamp`.
- `plugin.wasm` is built in the test and run through `core/wasmhost` with a fake host. Every view, including busy, validates with `spec/components`. Slow actions return the busy tree; notify completes them. A finished job applied by `ui open` is not applied again by the later notify, and a stray `addDone` on the home screen makes no `askHost` call. Declining Touch ID for the first of two added clusters removes only that cluster and names it in the error.
- Dist checks SHA256SUMS, manifest digests, and that no file contains `/Users/` or the home directory.
- The normal `kubed` build is checked for test-only variable names.
- The engine scenario (`-tags fakes`) installs the real `dist/` (including `kube/config`), unlocks, sees the busy view, adds a cluster from the stand-in `az`, talks to the fake AKS API through the Mac channel, writes both vaults' kubeconfigs, checks the shared `kube/config`, and locks.

## Decisions

- Cluster name is the first path segment of the channel URL so kubectl needs no extra header. `X-Cv-Cluster` is accepted when the path is `/`.
- `kubed` requires `CV_DATA_DIR` and keeps clusters.json and kubeconfigs there.
- Discover, add, and import are jobs: the RPC returns `{started:true}`, work runs in the daemon, and `discoverDone` / `addDone` / `importDone` notify the control connection.
- `askHost` runs in plugin.wasm after `addDone` or `importDone`, because only plugin.wasm can call the host. A finished job is applied only while that job is still pending (`varJob` matches and the screen is busy); `varJob` is cleared before Touch ID so a later notify cannot apply it again. A declined host removes that cluster and continues asking for the rest; the error names every dropped cluster.
- LastUsed is kept in memory and written at most once a minute, and on daemon stop.
- The daemon `Runner` applies a timeout and an output cap. Tests never run the real CLIs.
- TLS to the cluster uses the kubeconfig CA and, when the kubeconfig gives one, nothing else: the system's roots are trusted only for a kubeconfig with no `certificate-authority-data`, as kubectl does. CA data with no certificate `kubed` can read refuses the import or add (`the certificate authority in this kubeconfig cannot be read`, nothing stored); a cluster stored that way by an earlier version answers 502 `this cluster's certificate authority cannot be read: remove it and add it again` before any sign-in is run or request sent. `insecure-skip-tls-verify: true` is kept as the file says: that cluster's server is not checked at all, so its token goes to whoever answers at that address. The person is told before the address is approved: the plugin's words in the approval start with `Server certificate NOT checked` (`Server certificate NOT checked. Add cluster lab`, or `Server certificate NOT checked for 2 of 3. Add 3 clusters. Not checked: b, c`). The warning comes first and is under 60 characters because the app cuts a plugin's words from the end when a prompt is full of addresses. `kubed` reads the setting from the kubeconfig it stored (`certNotChecked` in the job result, `insecure` in `listClusters`), and the cluster table shows `server certificate not checked` in the Where column. The clusters the cloud tools hand over do not set it; an imported file can. Tests that use `httptest` set it in the canned kubeconfig because the fake certificate is not issued for the listen address.
- Merge concatenates cluster, context, and user blocks from each vault file. Context names already include the vault.
- Duplicate cluster names are uniquified rather than refused, so two subscriptions can both contribute `aks-prod`.

## Open issues

- Fake internet hosts only the AKS API. DOKS and LKE kubeconfigs can be stored, but a request to those hosts is refused by the fake dialer.
- kubelogin is an optional tool of the Azure CLI plugin. This tab reports when it is missing; installing it is the Azure tab's `addTool` action.
- A cluster that 0.14.0 imported from a file with several contexts holds the whole file. It keeps working only when a context with its name has the address recorded for it; otherwise it answers that it must be removed and the file imported again.
- The kubelogin sign-in is accepted only for the three AKS address suffixes Microsoft documents. Microsoft documents no private-cluster zone name for Azure China; a cluster whose address is under another name is refused.

## Tools

`kubectl` is the short-form range `>=1.36 <1.40` from dl.k8s.io, `kind: binary`, check `["kubectl","version","--client"]`. The plugin asks for runtime `certs`. A headless arm64 vault ran that check after a real install (`Client Version: v1.38.0`).
