# Azure CLI plugin

First-party plugin, built and installed like any other. `plugin.wasm` draws the tab. The `cli` daemon runs `az` inside the vault. Sign-in is `az login --use-device-code`. Tokens stay in `AZURE_CONFIG_DIR` inside the vault.

## Layout

```
plugins/azure-cli/
├── cvplugin.yaml
├── Makefile
├── wasm/           plugin.wasm (Go, wasip1, Extism ABI)
├── cli/            daemon
├── azstandin/      test stand-in for az and kubelogin
└── dist/           release folder, gitignored
```

The module is `github.com/dlebee/credential-vault/plugins/azure-cli` with a replace to `../..`. `plugin.wasm` uses `github.com/extism/go-pdk` v1.1.3.

## Manifest changes from the sample

- `author` is `credential-vault`.
- Daemon assets include both `cli-linux-arm64` and `cli-linux-amd64`.
- `az` uses `from: azl3:azure-cli`, `kind: rpm`, and a launcher (`python3.12 -sm azure.cli` with `PYTHONPATH`). `kubelogin` uses `from: github:Azure/kubelogin`, asset `kubelogin-linux-{arch}.zip`, checksum `kubelogin-linux-{arch}.zip.sha256`, and member `bin/linux_{arch}/kubelogin`.
- `runtimes: [libc, python, certs]`. Checks: `["az","version","-o","none"]` and `["kubelogin","--version"]`.
- No secret channel: this plugin never asks the user to type a token. Device-code sign-in happens in `az` inside the vault.

## What it does

Unlock calls `start`, which asks the daemon for `status`. The tab has these states:

| State | What the tab shows |
|---|---|
| signed out | warning, **Sign in to Azure**, tools table |
| waiting | `deviceCode` with the URL and code, muted hint, progress, log line, **Refresh** |
| signed in | **Signed in to Azure**, account and tenant (`keyValue`), subscriptions (`pick` many in a form), **Sign in again**, **Sign out**, tools table |
| error | error status with **Refresh** |

Only picked subscriptions are stored (`store` key `subscriptions`) and sent to the daemon (`setPicked`). Kubernetes lists AKS clusters from those ids.

The tools table shows `az` as installed and `kubelogin` as optional. **Add** calls host method `addTool` with `{"tool":"kubelogin"}`. When the Kubernetes plugin directory is present, the tab says AKS clusters need kubelogin.

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | snapshot: `state`, account, tenant, subscriptions, picked ids, tool versions, device code while waiting |
| `login` | starts `az login --use-device-code`, returns once the code is parsed |
| `logout` | `az logout` |
| `uninstall` | `az logout`, when the plugin is removed from the vault |
| `cv/kubernetes/v1/cluster-list` | AKS clusters in every enabled subscription, for Kubernetes |
| `cv/kubernetes/v1/kubeconfig` | params `{"id":"<sub>:<group>:<name>"}`; that cluster's kubeconfig, for Kubernetes |
| `cv/git/v1/git-hosts` | `{signedIn, account, hosts: ["dev.azure.com","*.visualstudio.com"]}`, for Git |
| `cv/git/v1/git-credential` | params `{"host"}`; an Entra token for Azure DevOps (`az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798`), `bearer` with its expiry, only for Azure DevOps hosts, for Git |

The `cv/...` methods are integration calls. They reach the daemon only through the vault's supervisor, from the plugin named; the vault refuses them from the Mac.

The daemon reads `CV_VAULT`, `CV_CONTROL_SOCKET`, `HTTPS_PROXY`, and `SSL_CERT_FILE`. It sets `AZURE_CONFIG_DIR` to `/root/.cv/plugins/azure-cli` when that directory can be created, otherwise a directory next to the control socket. `az` is taken from `CV_AZ_BIN`, then `CV_TOOLS_DIR`, then `PATH`.

`Runner` is exec with args, env, and stdin, a timeout, and a 1 MiB output cap. Login uses a 15 minute timeout.

## Tests

```
cd plugins/azure-cli
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon tests use unix sockets in `t.TempDir()` and the `azstandin` binary, including an empty subscription pick.
- Wasm tests build `plugin.wasm` and drive start, every view state, and each button and form event through `core/wasmhost`.
- Dist tests check `SHA256SUMS`, manifest digests, `spec/manifest`, and that no release file contains `/Users/` or the home directory.
- The engine scenario (`-tags fakes`) installs `dist/` on fakes, unlocks, signs in, picks a subscription, and locks.

## Decisions

- Subscriptions use `pick` rather than the sample `list`, because the brief asks for a pick and a store write.
- Sign-in again, Sign out, and Save subscriptions follow the approved screen and the brief; the signed-in sample omits those buttons.
- The Add button talks to `addTool`. The engine asks Touch ID, resolves the tool, pushes it into the open vault, and records it in the installer.
- Device-code wait polls every 20 ms with an injected interval in tests.

## Open issues

- The daemon looks in `CV_TOOLS_DIR` (`/usr/local/lib/cv/tools`) and on `PATH`. The vault `/init` puts `/root/.cv/tools` on `PATH`, and the supervisor copies that `PATH`.
- graph.microsoft.com is on the allowlist and is not called by this daemon; `az` may use it.
- A headless arm64 vault ran `az version -o none` (exit 0, empty output) and `kubelogin --version` after a real install.
