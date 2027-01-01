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
- `runtimes: [libc, shell, python, certs]`. `shell` is there for kubelogin: its `azurecli` sign-in, the one this plugin runs for AKS clusters, starts `az account get-access-token` through `/bin/sh`, and only the shell runtime puts one in the vault. Checks: `["az","version","-o","none"]` and `["kubelogin","--version"]`.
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

## az on the Mac

**Use this sign-in for az in Terminal** (tab, each vault has its own switch, off by default) makes the `az` installed on the Mac use this vault's sign-in while the vault is open. The token stays in the vault.

What runs where:

- The app puts `<root>/bin/az`, a link to its helper `cv`, first on PATH with a marked block in `~/.zshrc` (`core/engine/azhookup.go`). It goes in with the first vault that is switched on and out with the last, and the file is then as it was. Switching on asks for approval, for that vault only; switching off asks nothing. It covers new Terminal windows and programs that read `~/.zshrc`, such as Claude Code.
- Off in one vault changes nothing in another. Off does not wait for the plugin: the app empties the vault's exports and stops serving its `az` channel itself (`core/engine/azserve.go`), and while the switch is off it writes whatever the plugin exports as an empty file. The plugin is told right after, so its daemon stops too.
- That the switch is on is a record of the app's own, `<root>/switches/azure-cli/<vault>.json`, written after the approval and checked with the state key (`core/engine/switches.go`). The block in `~/.zshrc` alone switches nothing on: a block without a record is taken out. With a record, a block or link that went missing is put back.
- An app before 0.19 (Windows: 0.6) has one switch for the whole Mac. When it was on, every vault with Azure CLI is on after the app's update; new vaults start off. This plugin works with both, and its tab says which it is.
- `cv`, started as `az`, picks the vault and then runs the Mac's own `az` (`cmd/cv/az.go`). No open vault that is on: your own az login. Several: the top one in **All vaults**, or the one you name with `CV_VAULT=<name> az …`. An `AZURE_CONFIG_DIR` you set yourself wins, unless `CV_VAULT` is set too.
- The `az` channel is az's HTTPS proxy (`cli/macproxy.go`). It ends TLS inside the vault with a certificate authority made and kept there; only that az process trusts it.

Exports, per vault under `az/<vault>/`, empty while the switch is off:

| File | Holds |
|---|---|
| `azureProfile.json` | the account and its subscriptions, from the vault's az |
| `msal_token_cache.json` | az's token cache with a placeholder as refresh token |
| `ca.pem` | the vault's certificate (public part) |
| `proxy` | the channel's address |

az writes in its folder, so the wrapper keeps a copy per vault in `<root>/az-mac/<vault>`, with your own `~/.azure/config` (defaults, output format) copied in. The copy goes when Azure CLI is removed from that vault or the vault is destroyed, and so does its switch. `~/.azure` is only read; extensions are shared through `AZURE_EXTENSION_DIR`.

The wrapper checks these files before az sees them (`cmd/cv/az.go`), and refuses with a sentence naming the file otherwise:

- `proxy` must be `http://127.0.0.1:<port>` alone, and the port must be the one the app opened for the `az` channel (the app's own `<root>/channels/<vault>/azure-cli/az/port`). az is never sent to another host or port.
- `azureProfile.json` must have the form above: an installation id and subscriptions of a user in `AzureCloud`, with the fields `cli/macfiles.go` writes and no others, at most 4 MB.
- `msal_token_cache.json` must hold only `Account`, `RefreshToken` and `AppMetadata` entries of short text values (256 bytes), where every `secret` is a `cv-placeholder-…` value. An access token, an id token or anything token-sized is refused.
- az gets both JSON files written again from what was read, not the plugin's bytes.

Behind the vault every download of az comes through the vault's proxy under the vault's certificate, so the wrapper keeps az from installing programs unasked:

- `AZURE_BICEP_USE_BINARY_FROM_PATH=true` while the vault's az folder has no Bicep: az uses a `bicep` on its PATH instead of downloading one at the first `.bicep` file. A Bicep you installed with your own az (`bin/bicep` in your `AZURE_CONFIG_DIR` or `~/.azure`, a file that can run) is found: that `bin` folder is put on az's PATH, first, as your own az uses that copy before any other. Two cases follow your own az too: with `use_binary_from_path` set to true (environment or `[bicep]` in your config) PATH is left as it is, and with the setting left to az on a build server (`GITHUB_ACTIONS` or `TF_BUILD`) the folder goes last. Where no Bicep is found, a command with a `.bicep` or `.bicepparam` file (`az deployment`, `az stack`, `az ts`, `az bicep`) gets one line before az starts, saying to run `az bicep install`. `az bicep install` and `az bicep upgrade` run as you typed them and install into `<root>/az-mac/<vault>/bin`; after that the variable is no longer set and az uses that copy with your own setting.
- `AZURE_EXTENSION_USE_DYNAMIC_INSTALL=yes_prompt`: a command of an extension you do not have asks before installing it, and without a terminal fails instead of installing. Your own `no` (environment or `[extension]` in your config) is kept; `yes_without_prompt` is not.
- Self-upgrade and telemetry are off in the folder's config, as before.

What you ask for by name (`az bicep install`, `az extension add`, `az aks install-cli`, `az upgrade`) is not stopped, and while the vault is open it is fetched through the vault. So is a Bicep version pinned in a project's `bicepconfig.json`, which newer az downloads by itself. Lock the vault first to fetch these outside it.

What the proxy does with a request:

| Request | Answer |
|---|---|
| to a Microsoft sign-in host | answered in the vault, never sent on: a placeholder that names the audience |
| with a placeholder this vault made (Bearer, Basic password, auxiliary tokens, a registry's token exchange) | gets the vault's token for that audience, only for a host in the fixed table in `cli/audiences.go`; otherwise refused with the reason |
| with a placeholder that has expired or was ended | 401 that says to run the command again |
| with any other credential, or none | sent on unchanged, no token added; Key Vault's and Storage's 401 challenges come back to az |
| to a host without a network rule | 403 that names the host and says to add a rule |
| with a method az does not send (`TRACE`, `CONNECT` inside the tunnel, ...) | 405 before any token is read; `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` and `OPTIONS` go on |

Placeholders are signed with a secret kept in the vault, so only a program that can read the exported files (mode 0600) can use the channel for a token. Cookies are dropped both ways.

An access placeholder lasts an hour, with five minutes of slack; az gets the next one by itself, also during a long operation. **Sign out** and switching off end the secret, so every placeholder given before is refused from then on. The next sign-in or switch-on makes a new secret and new files, which the wrapper puts in az's folder at the next command. An az that was running meanwhile says to run the command again. A lock changes nothing. A vault that was locked while the switch went off and on again does not notice, and keeps its placeholders.

An answer that holds a token the proxy put in its request (the main one, an auxiliary one, or the one in a registry's exchange) does not reach the Mac: in any header, including an early (1xx) answer's, which is left out. Bodies are read too: the proxy drops the caller's `Accept-Encoding`, the vault's transport asks for gzip and undoes it, and every body that is not an upgraded connection is searched as it passes. Characters at the end of what has arrived that a token could be made of (letters, digits and `-._~+/=`, up to a token's length) wait for the next ones; everything else goes on at once, so logs and downloads stream line by line as before. An answer that breaks off on the way ends without what was waiting. A small text or JSON answer (at most 64 KiB, of a known length) that holds the token is refused whole with 502; in any other body the answer breaks off before the token (the connection is cut, so the client sees a failed transfer). A trailer that holds it is dropped. A small text answer in a compression other than gzip is refused with 502, since it cannot be read. Answers that were gzip upstream arrive plain, without `Content-Length`. Requests that carried no token of the vault's keep their own `Accept-Encoding`, and their answers are not read.

Limits:

- Only the hosts in the manifest are allowed at first. Key Vault, Storage, `dev.azure.com` and the rest need a network rule in the vault. One Azure DevOps host is allowed from the start, `app.vssps.visualstudio.com`, which lists your organizations for the Git plugin. It takes the Azure DevOps token like the others, and it also has a call that returns an Azure DevOps session token, which works without the vault.
- Hosts where a customer's own code can read the request (`*.scm.azurewebsites.net`, container apps) never get a token. Commands that need one there work in the vault's Shell tab.
- `az login`, `az logout` and `az account clear` are refused while a vault is used.
- Some commands' own output is a secret: `az acr login` (a registry token of a few hours, kept by docker), `az aks get-credentials`, storage keys and SAS links, Key Vault secrets. They reach the Mac as they would from any az.
- Azure's public cloud only, and only the default subscription's account.

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | snapshot: `state`, account, tenant, subscriptions, picked ids, tool versions, device code while waiting |
| `login` | starts `az login --use-device-code`, returns once the code is parsed |
| `logout` | `az logout`: signs out the default subscription's account |
| `uninstall` | `az account clear`, when the plugin is removed from the vault: signs out every account |
| `macSetup` | params `{"on"}`, the switch; the exported files for az on the Mac, empty when off |
| `cv/kubernetes/v1/cluster-list` | AKS clusters in every enabled subscription, for Kubernetes |
| `cv/kubernetes/v1/kubeconfig` | params `{"id":"<sub>:<group>:<name>"}`; that cluster's kubeconfig as `az aks get-credentials` writes it (a `kubelogin` exec entry), for Kubernetes |
| `cv/kubernetes/v1/kube-credential` | params `{"server", "exec": {"apiVersion","command","args"}, "check"}`; the sign-in for an AKS cluster, for Kubernetes (see **AKS sign-in** below) |
| `cv/git/v1/git-hosts` | `{signedIn, account, hosts: ["dev.azure.com","*.visualstudio.com"]}`, for Git |
| `cv/git/v1/git-credential` | params `{"host"}`; an Entra token for Azure DevOps (`az account get-access-token --resource 499b84ac-1321-427f-aa17-267ca6975798`), `bearer` with its expiry, only for Azure DevOps hosts, for Git |

The `cv/...` methods are integration calls. They reach the daemon only through the vault's supervisor, from the plugin named; the vault refuses them from the Mac.

### AKS sign-in

The Kubernetes plugin runs no sign-in command. For a cluster whose kubeconfig has an `exec` entry it sends that entry (the command's base name and its arguments, never the file's `env`) and the cluster's address to the plugins that declare `v1/kube-credential`. This plugin answers for `kubelogin`, the command AKS kubeconfigs use, and owns everything about it:

```json
{"server": "https://aks-prod-dns-1a2b3c.hcp.eastus.azmk8s.io:443",
 "exec": {"apiVersion": "client.authentication.k8s.io/v1beta1", "command": "kubelogin",
          "args": ["get-token", "--login", "devicecode", "--server-id", "6dae42f8-4368-4678-94ff-3960e28e3630"]},
 "check": false}
```

| Answer | When |
|---|---|
| `{"mine": false}` | the command's base name is not `kubelogin`: a shell, `az`, another cloud's helper. Nothing is run |
| `{"mine": true, "refused": "<reason>"}` | a kubelogin entry that fails a check below, an address that is not AKS, kubelogin missing, or kubelogin failing |
| `{"mine": true, "exec": {...}, "problem": "<reason>"}` | to `"check": true`: acceptable, nothing run; `problem` is `kubelogin is missing: add it from the Azure CLI tab` when it is |
| `{"mine": true, "token": "...", "expiresAt": "...", "exec": {...}}` | the token and its end, from the `ExecCredential` kubelogin printed on its standard output |

`exec` in an answer is the checked entry for kubectl in the vault's shell: `kubelogin` with the arguments this plugin built.

A kubeconfig can come from someone else, so its entry is never run as written:

- the command's name must be `kubelogin` and its first argument `get-token`;
- options a person's own file can hold that change nothing in what is run are read and dropped, value included: `--cache-dir` and `--token-cache-dir` (where kubelogin keeps its own sign-ins; `kubelogin convert-kubeconfig` carries them over), `--subscription` / `-s` (which az account), `--redirect-url` and `--login-hint` (for a browser sign-in);
- `--pop-enabled`, `--pop-claims` and `--legacy` are refused with their own message (`this kubeconfig asks kubelogin for a proof-of-possession token (--pop-enabled), which the vault cannot get: use a kubeconfig without it`): they ask for another kind of token, so dropping them would send the cluster something else than the file asks for;
- any other option is refused by name (`--client-secret`, `--federated-token-file`, `--authority-host`, `--azure-config-dir`, ...), and so is an option given twice or without its value;
- `--server-id` must be the AKS server application `6dae42f8-4368-4678-94ff-3960e28e3630` (the same in every Azure cloud), tenant and client must be GUIDs, and the environment one of the cloud names kubelogin knows;
- `--login` must be `azurecli`, `devicecode` (what `az aks get-credentials` writes) or `interactive` (what `kubelogin convert-kubeconfig -l interactive` writes). All three run as `azurecli`: the vault has az's sign-in and nobody can answer a device code or a browser from inside it. `spn`, `ropc`, `msi`, `azd`, `workloadidentity` and `azurepipelines` are refused;
- the cluster's `server` must be an AKS API server address: `https`, port 443 or none, and a host name under `.azmk8s.io` (Azure public, private clusters included), `.cx.aks.containerservice.azure.us` (Azure US Government) or `.cx.prod.service.azk8s.cn` (Azure China), matched on a whole label. The Azure sign-in is a token any AKS cluster of that person would take, so none is given for another address: `this cluster asks for an Azure sign-in, but its address is not an AKS address, so no token is given for it`;
- the daemon builds the arguments itself from those checked values and runs the vault's `kubelogin` (from `CV_KUBELOGIN_BIN`, then `CV_TOOLS_DIR`, then `PATH`) with az's own environment. The file's argument list, command path and `env` are not used. The token is read from kubelogin's standard output alone, which must be the `ExecCredential` and nothing else: a warning or an error on its other output can neither hide the token nor be taken for one. When kubelogin fails, the reason says to sign in again and repeats nothing of its output but Entra's error number.

Every check runs at each question, a check or a token. A sign-in takes seconds (kubelogin starts az), so these calls are answered side by side on the control connection, not one after the other; the Kubernetes plugin asks for at most four at once and keeps each token until it is close to its end.

The daemon reads `CV_VAULT`, `CV_CONTROL_SOCKET`, `HTTPS_PROXY`, and `SSL_CERT_FILE`. It sets `AZURE_CONFIG_DIR` to `/root/.cv/plugins/azure-cli` when that directory can be created, otherwise a directory next to the control socket. `az` is taken from `CV_AZ_BIN`, then `CV_TOOLS_DIR`, then `PATH`.

`Runner` is exec with args, env, and stdin, a timeout, and a 1 MiB output cap. Its result holds the tool's two outputs together (`Stdout`, `Stderr`) and its standard output alone (`Out`). Login uses a 15 minute timeout.

## Tests

```
cd plugins/azure-cli
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon tests use unix sockets in `t.TempDir()` and the `azstandin` binary, including an empty subscription pick. `kubelogin_test.go` covers the AKS sign-in: the argument rules, the AKS addresses, a check that runs nothing, each refusal, kubelogin missing or failing, and calls answered side by side.
- Wasm tests build `plugin.wasm` and drive start, every view state, and each button and form event through `core/wasmhost`.
- Proxy tests use a fake Azure and a fake egress. One runs the Mac's real `az` against them in a folder of its own; it is skipped where az is not installed.
- Dist tests check `SHA256SUMS`, manifest digests, `spec/manifest`, and that no release file contains `/Users/` or the home directory.
- The engine scenario (`-tags fakes`) installs `dist/` on fakes, unlocks, signs in, picks a subscription, and locks. A second one installs the Kubernetes plugin of this repository beside it: Kubernetes takes an AKS cluster from the stand-in az with a kubelogin kubeconfig, and a request on its channel gets its token through `v1/kube-credential` from the stand-in kubelogin, which asks the stand-in az. It then looks for that token in the audit log, the app's log, the network activity and every file of the app and the vault, and puts the cluster back the way an earlier Kubernetes plugin stored it to see it claimed and working after an unlock.

## Decisions

- Subscriptions use `pick` rather than the sample `list`, because the brief asks for a pick and a store write.
- Sign-in again, Sign out, and Save subscriptions follow the approved screen and the brief; the signed-in sample omits those buttons.
- The Add button talks to `addTool`. The engine asks Touch ID, resolves the tool, pushes it into the open vault, and records it in the installer.
- Device-code wait polls every 20 ms with an injected interval in tests.

## Open issues

- The daemon looks in `CV_TOOLS_DIR` (`/usr/local/lib/cv/tools`) and on `PATH`. The vault `/init` puts `/root/.cv/tools` on `PATH`, and the supervisor copies that `PATH`.
- graph.microsoft.com is on the allowlist and is not called by this daemon; `az` may use it.
- A headless arm64 vault ran `az version -o none` (exit 0, empty output) and `kubelogin --version` after a real install.
- The Microsoft-documented AKS address suffixes are the only ones a token is given for. Microsoft documents no private-cluster zone name for Azure China; a cluster whose address is under another name is refused.
- The AKS sign-in was tested with the stand-in az and kubelogin only.
