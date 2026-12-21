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

`kubed` is a reverse proxy inside the vault. The app opens the `kubectl` channel on `127.0.0.1` with TLS and a client certificate. The exported kubeconfig sets each context server to that channel plus `/<cluster>`. `kubed` strips `Authorization`, `Proxy-Authorization`, and `Impersonate-*` from the Mac request, adds the credentials stored in the vault, and forwards to the real API. HTTP/1.1 upgrades (WebSocket and SPDY) are passed through so watch, `logs -f`, exec, and port-forward work.

**Add clusters** lists clusters from the other cloud tools in the same vault:

- `az account list` and `az aks list`, then `az aks get-credentials`
- `doctl kubernetes cluster list` and `doctl kubernetes cluster kubeconfig save`
- `linode-cli lke clusters-list` and `linode-cli lke kubeconfig-view`

The picker groups by where the cluster lives. Group select-all is a button per group. Credentials are written `0600` under `CV_DATA_DIR` and are never exported. Each cluster API host is requested with `askHost` (dynamic rules, Touch ID per cluster). **Import kubeconfig** adds clusters from a file pick. **Remove** drops the selected rows.

Two clusters that share a name (for example `aks-prod` in two Azure subscriptions) get unique stored names (`aks-prod`, `aks-prod-2`). Names are sanitised so `/` cannot become a second path segment on the channel.

**k9s** is an optional tool (`github:derailed/k9s`, checked against the release's `checksums.sha256`). The Use tab shows **Add k9s** until it is installed; the click asks Touch ID through `addTool`, and then the tab says to run `k9s` in the vault shell and offers **Remove k9s**, which takes it out of the vault through `removeTool` (Touch ID); kubectl and clusters stay. k9s reads the merged `~/.kube/config` kubed writes in the vault, so it sees the same clusters as kubectl. `status` reports `k9s: true` once it is on the path.

AKS clusters whose kubeconfig uses `kubelogin` run that binary as an exec credential when it is installed (optional Azure CLI tool). The status line says when it is missing. Exec tokens are cached until `status.expirationTimestamp` is close, and a cached token is dropped when the cluster answers 401.

Exports:

- `kube/{{vault}}.config` — contexts named `<vault>/<cluster>`, server = channel address, client cert/key/CA from `start`
- `kube/config` — `merge` of the vaults whose file starts with `# cv-shared: open`. Each vault's file starts with that line: `open` while the vault is unlocked and its switch (**List <vault> in the shared kubeconfig while unlocked**, Use tab, kept in the plugin store) is on, `locked` once `stop` rewrites it at lock (the engine applies exports written in `stop`), `off` while the switch is off. The vault's own file always keeps its clusters; files without the line count as open. `plugin.wasm` implements `merge`. Shared merge runs after plugin.wasm returns. The engine scenario installs the real `dist/` and checks that `exports/kubernetes/kube/config` contains both vaults' contexts. plugin.wasm merge of two vaults is also checked in the wasm test.
- **kubectl on this Mac uses the shared kubeconfig** (Use tab, one switch for the whole Mac): the app, not `plugin.wasm`, makes `~/.kube/config` a link to `kube/config` through the `macHookup` host call. Turning it on asks for Touch ID in the app's own prompt, naming the plugin and kubectl on this Mac; turning it off asks nothing. Your own `~/.kube/config` is renamed to `~/.kube/config.credential-vault-original`, never written, and a copy is kept in `<root>/kube-hookup/backup`; off removes the link and renames your file back unchanged. If something else replaced `~/.kube/config` while it was on, off leaves that alone and the switch stays disabled until you put your file back. Removing Kubernetes from its last vault turns it off. A `KUBECONFIG` set in your shell still wins over `~/.kube/config`.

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

- Daemon tests use unix sockets in `t.TempDir()`, a fake `Runner`, and `httptest` TLS upstreams (forward, strip forged headers, watch, mid-stream close, 401, kubelogin exec tokens, token refresh, name collisions, LastUsed debounce).
- A fakes-tagged daemon test proxies to `core/fakes/internet` AKS through a local CONNECT proxy. kubelogin and token-refresh tests keep `httptest` because they need to count exec runs and inject `expirationTimestamp`.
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
- TLS to the cluster uses the kubeconfig CA. Tests that use `httptest` set `insecure-skip-tls-verify` in the canned kubeconfig because the fake certificate is not issued for the listen address.
- Merge concatenates cluster, context, and user blocks from each vault file. Context names already include the vault.
- Duplicate cluster names are uniquified rather than refused, so two subscriptions can both contribute `aks-prod`.

## Open issues

- Fake internet hosts only the AKS API. DOKS and LKE kubeconfigs can be stored, but a request to those hosts is refused by the fake dialer.
- kubelogin is an optional tool of the Azure CLI plugin. This tab reports when it is missing; installing it is the Azure tab's `addTool` action.
- Multi-context import currently keeps the first cluster and user of a combined file when the document is large; cloud CLIs emit one context per file.

## Tools

`kubectl` is the short-form range `>=1.36 <1.40` from dl.k8s.io, `kind: binary`, check `["kubectl","version","--client"]`. The plugin asks for runtime `certs`. A headless arm64 vault ran that check after a real install (`Client Version: v1.38.0`).
