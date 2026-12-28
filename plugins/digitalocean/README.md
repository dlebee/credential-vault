# DigitalOcean plugin

First-party plugin for DigitalOcean. It is built and installed like an external plugin: a manifest, `plugin.wasm` in the app, and a `cli` daemon in the vault. The daemon runs `doctl`. The API token never enters `plugin.wasm`.

## Layout

```
plugins/digitalocean/
├── cvplugin.yaml
├── Makefile
├── wasm/                  plugin.wasm (Go, wasip1, Extism ABI)
├── cli/                   daemon
├── doctlstandin/          test stand-in for doctl
└── dist/                  build output, gitignored
```

The module is `github.com/dlebee/credential-vault/plugins/digitalocean`. It replaces the app module with `../..`. `plugin.wasm` depends on `github.com/extism/go-pdk` v1.1.3.

## Build

```
cd plugins/digitalocean
make
```

`make` writes `dist/` with `-trimpath` and `-buildvcs=false`. `SHA256SUMS` lists every other file in `dist/`. Daemon assets are `cli-linux-arm64` and `cli-linux-amd64`.

## What it does

The app installs `doctl` (`>=2.19 <3` from `github:digitalocean/doctl`) into the vault. `cli` runs it through a `Runner` (exec, timeout, output cap).

Not signed in: **Sign in with a token…** calls `askSecret` with label `API token` and a reason that names DigitalOcean. The app writes the typed bytes to the daemon's `secret` unix channel. The daemon writes `access-token` into doctl's config under `CV_DATA_DIR` and checks it with `doctl account get`. **Check again** starts a refresh.

Signed in: account (`keyValue`), Kubernetes clusters (name, region, version, `added` when the Kubernetes plugin store lists that cluster), **Refresh**, **Sign out**, a tools table with `doctl`'s version, and a note that the plugin reaches only `api.digitalocean.com`.

`doctl` uses `HTTPS_PROXY` from the supervisor, so its traffic is the vault egress path. State lives in `CV_DATA_DIR`; doctl's config, with the token, in the vault's home (`~/.config/doctl`).

Removing the plugin deletes the token: the daemon does it when asked, and the vault's agent does it after that whatever the daemon answered. From a locked vault it goes at the next unlock.

## Manifest changes from the sample

The agreed sample (`docs/rewrite/samples/manifests/digitalocean.cvplugin.yaml`) listed `cli: {}` and only `cli-linux-arm64`. This plugin:

- Sets author `credential-vault` and ships both linux daemon assets.
- Adds `tools.doctl.from: github:digitalocean/doctl`. The sample range alone is not a source the resolver knows (`kubectl` is the only built-in name).
- Adds a `secret` channel of type `unix` on `cli`. `askSecret` delivers the token on a channel pipe; without that channel the engine refuses the call. The token must not travel through plugin.wasm or the control JSON-RPC.
- Sign-in writes the token into doctl's own config because real `doctl auth init` refuses a token on a non-terminal stdin (`unknown terminal`). The token is never passed with `-t` or in an environment variable.

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | `{signedIn, signingIn, email, team, clusters, doctlVersion, doctlState, error, signInError}` |
| `refresh` | `{started: true}`; the daemon then notifies `refreshDone` with the status snapshot |
| `signOut` | `{started: true}`; the daemon then notifies `signOutDone` with the status snapshot |

The secret channel protocol is a 4-byte big-endian length, then that many bytes. The daemon starts sign-in, writes `ok\n`, and closes. When sign-in finishes it notifies `signInDone` with the status snapshot. A failed sign-in sets `signInError` to `DigitalOcean rejected the token` or `doctl auth failed`. Stdin, doctl output, and the token are never copied to a log or a JSON-RPC result.

Environment: `CV_VAULT`, `CV_CONTROL_SOCKET`, `CV_CHANNEL_SECRET_SOCKET`, `CV_DATA_DIR`. The daemon sets `HOME` and `XDG_CONFIG_HOME` to `CV_DATA_DIR` for `doctl`. A fakes build (`-tags fakes`) also reads `CV_DOCTL`. A normal build has no such path. `HTTPS_PROXY` and `SSL_CERT_FILE` are passed through to `doctl`.

## Screen states

Every tree is checked with `spec/components`.

| State | What the tab shows |
|---|---|
| Signed out | warning status, short token instructions, **Sign in with a token…**, **Check again**. A failed sign-in adds an error status with `signInError` above that view. |
| Signed in | ready status, account key/value, clusters table, Refresh / Sign out, tools table, reach note |
| Error | error status when `doctl` is missing or a call fails, **Check again** |
| Progress | warning status and a `progress` bar after a click, until the daemon notifies that the work finished |

The sample signed-out tree still describes pasting a token in the vault shell. The approved screens and this brief use `askSecret` instead.

## Tests

```
cd plugins/digitalocean
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon unit tests use unix sockets in `t.TempDir()` and the `doctl` stand-in. Piped `auth init` fails like the real tool. `account get` and `kubernetes cluster list` read `access-token` from doctl's config. A recording `Runner` checks that the token is in `config.yaml` mode `0600` and not in argv or env. A bad token sets `signInError` and does not echo the token.
- With `-tags fakes`, the stand-in talks to `core/fakes/internet` through a CONNECT proxy.
- Wasm tests build `plugin.wasm` and run it through `core/wasmhost` with a fake host: start, signed-out and signed-in views, progress views returned by clicks, notify redraws, every button, `askSecret` params, and a bad-token error view.
- Dist tests run `make dist`, check digests, `spec/manifest`, and that no file contains `/Users/` or the home directory.
- A normal build of `cli` must not contain test-only variable names.
- `engine_test.go` installs `dist/` into `core/engine` on fakes: unlock, signed-out view, sign in with a token, progress, signed-in view, lock. It asserts the token is absent from the view, logs, and audit entries.

The engine test puts the stand-in on `PATH` and builds the daemon with `-tags fakes`. The fake VM does not add the guest tools directory to `PATH`, and `resolver.Fetch` stores the GitHub asset bytes as `doctl` without unpacking the tarball.

## Decisions

- Sign-in is `askSecret`, not `doctl auth init` in a shell. That matches the approved token prompt and keeps the value off the Mac UI.
- Real `doctl auth init` will not read a piped token, so the daemon writes `$XDG_CONFIG_HOME/doctl/config.yaml` and then runs `doctl account get -o json`. A failed check removes the file.
- `plugin.wasm` only sees `delivered` or `cancelled`. After delivery it returns the progress view; the daemon notifies when sign-in finishes.
- Slow clicks (`Check again`, `Refresh`, `Sign out`) return the progress view at once. The daemon does the work and notifies. The engine delivers that as `ui` `notify` and redraws.
- Cluster `added` is true when the Kubernetes plugin store (`clusters.json` under the vault data root, or `/root/.cv/plugins/kubernetes`) lists the cluster name.
- Failures become short messages such as `doctl account get failed` or `DigitalOcean rejected the token`. The token is never in those strings.
- Source manifest digests stay the placeholder `sha256:…`. The build writes real digests into `dist/cvplugin.yaml`.

## Open issues

- The sample signed-out component tree is out of date relative to `askSecret`.
- The approved signed-in screen shows **Add** on clusters the Kubernetes plugin does not have. Adding a cluster is the Kubernetes plugin's job; this tab only marks clusters already present.
- The daemon looks up `doctl` on `PATH` and at `/usr/local/lib/cv/tools/doctl`. `/init` puts `/root/.cv/tools` on `PATH`.
- A real install unpacks `doctl-{version}-linux-{arch}.tar.gz` member `doctl` and checks `doctl-{version}-checksums.sha256`. Runtime: `certs`. Check: `["doctl","version"]`. A headless arm64 vault printed `doctl version 2.19.0-release`.
- The Kubernetes plugin on `rw/plugin-kubernetes` still stores clusters under `CV_KUBE_STATE` or `/root/.cv/plugins/kubernetes`. This daemon also looks in `<vault data>/kubernetes/kubed`, which is where `CV_DATA_DIR` would put kubed after that plugin moves.
