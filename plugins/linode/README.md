# Linode plugin

First-party plugin for Linode. It is built and installed like any other plugin: a manifest, `plugin.wasm`, and a `cli` daemon. The daemon runs `linode-cli` inside the vault. The tab signs in with an API token, then shows the account, LKE clusters, Refresh, Sign out, and the tools table. For Kubernetes, the token needs an `lke` scope. The daemon reads the token's scopes (`X-OAuth-Scopes` from `linode-cli profile view --debug`); a token without `lke` is fine for everything else, so the daemon never asks LKE, the tab shows a small muted note instead of the cluster table, and the Kubernetes plugin's cluster list gets no Linode clusters. The vault may reach only `api.linode.com`.

## Layout

```
plugins/linode/
├── cvplugin.yaml
├── Makefile
├── wasm/                  plugin.wasm (Go, wasip1, Extism ABI)
├── cli/                   daemon
├── testdata/standin/      linode-cli stand-in for tests
└── dist/                  build output, gitignored
```

The module is `github.com/dlebee/credential-vault/plugins/linode`. It replaces the app module with `../..`. `plugin.wasm` depends on `github.com/extism/go-pdk` v1.1.3.

## Build

```
cd plugins/linode
make
```

`make` writes `dist/` with `-trimpath` and `-buildvcs=false`. `SHA256SUMS` lists every other file in `dist/`.

## Manifest changes from the sample

The agreed sample `docs/rewrite/samples/manifests/linode.cvplugin.yaml` is the starting point. This copy changes:

- `author` is `credential-vault`.
- Both `cli-linux-arm64` and `cli-linux-amd64` are assets.
- `linode-cli` is resolved from `pypi:linode-cli`. The sample range alone is not a known tool name, so Install would otherwise try the public internet or fail.
- The `cli` daemon has a unix channel named `secret`. `askSecret` writes the typed token to a named channel on a daemon. Without that channel the engine refuses the call, and the token would have nowhere to go except through `plugin.wasm`.

## What it does

Not signed in, the tab matches the approved screen: warning status, a short explanation, **Sign in with a token…**, and **Check again**. Sign in calls `askSecret`. The app draws the native prompt (`DSecret`) and writes the token to the daemon's `secret` channel. `plugin.wasm` only sees `delivered` or `cancelled`.

The daemon reads the 4-byte length and the token, runs `linode-cli configure --token` with the token on stdin, and if that does not leave a config file it writes `~/.config/linode-cli`. After configure the config file is chmod `0600`. `HOME` for the tool is a state directory next to the control socket, so the token stays in the vault (and in tests, in the temp dir). The daemon then checks the token with `linode-cli account view --json`. A rejected token is not kept.

Removing the plugin deletes the token: the daemon does it when asked, and the vault's agent does it after that whatever the daemon answered. From a locked vault it goes at the next unlock.

Signed in, the tab shows the account, LKE clusters, **Refresh**, **Sign out**, the `linode-cli` tools row, and that the plugin reaches only `api.linode.com`.

The sample trees `linode-signed-out.json` still describe the older Shell paste flow. The approved screens and this brief replace that with `askSecret`.

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0.

| Method | Result |
|---|---|
| `status` | `{signedIn, email, clusters, toolVersion, toolState, error}` |
| `refresh` | same as `status` |
| `signOut` | removes the config file, then `status` |

The secret channel protocol is a 4-byte big-endian length, then that many bytes. The daemon writes `ok\n` only after the token is stored and accepted.

The daemon runs `linode-cli` through `Runner` (args, env, stdin, timeout, 1 MiB output cap). It never puts the token on argv, in a JSON-RPC result, or in a log line.

## Screen states

- Signed out: warning, explanation, **Sign in with a token…**, **Check again**. This matches `DP_linode`.
- Signed in: account table, LKE cluster table, Refresh, Sign out, tools table, host note.
- Error: status level `error` or `warning` with the daemon message. The token is never in that text.

## Tests

```
cd plugins/linode
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon unit tests use unix sockets in `t.TempDir()` and the stand-in CLI.
- With `-tags fakes`, a daemon test points the stand-in at `core/fakes/internet` through a local CONNECT proxy.
- `plugin.wasm` is built in the test and run through `core/wasmhost` with a fake host. Every view validates with `spec/components`. Check again calls `status`, Refresh calls `refresh`, Sign in calls `askSecret`, Sign out calls `signOut`.
- Dist checks SHA256SUMS, manifest digests, `spec/manifest`, and that no file contains `/Users/` or the home directory.
- `engine_test.go` installs `dist/` on fakes and drives unlock, signed-out view, token sign-in, refresh, and lock. The token must not appear in the view, logs, or audit entries.

## Decisions

- Sign-in is `askSecret`, not a Shell paste. The sample signed-out tree is out of date relative to the approved screens.
- The daemon writes linode-cli's config file when `configure --token` is interactive, which the real tool is when defaults are missing.
- Tests never run the real `linode-cli`. The stand-in answers like the tool, from canned data or from the fake Linode API.
- The engine test puts the stand-in on `PATH`. The fake VM does not put the guest tools directory on the daemon `PATH`.
- `plugin.wasm` imports `spec/protocol`. Those packages build for wasip1.

## Open issues

- `/init` puts `/root/.cv/tools` on `PATH`. The supervisor copies that `PATH`.
- `guest/supervisor` does not set `HOME`. The daemon sets `HOME` only for `linode-cli` children.
- Real `linode-cli configure --token` may still prompt for region, type, and image. The config-file fallback covers that; a later pass can feed those defaults on stdin.
- LKE cluster addresses are left to the Kubernetes plugin, as the sample says.
- Progress during a slow `linode-cli` call is not shown: `ui` waits for the daemon and then returns the result tree.

## Tools

`linode-cli` comes from `pypi:linode-cli` as a hashed wheel plus dependency wheels, `entry: linodecli`. PEP 440 pre-releases such as `1.0.0b0` are skipped in the version list. Runtimes: `libc`, `python`, `certs`. Check: `["linode-cli","--version"]`. A headless arm64 vault printed `linode-cli v5.72.0`. Its launcher sets `LINODE_CLI_SUPPRESS_VERSION_WARNING=1` (0.1.1), which hides linode-cli's "please update" notice, useless in a vault. It does not stop the "Unable to determine if a new linode-cli package is available" line: in 5.72.0 linode-cli asks PyPI whenever the API's spec is newer than its own, the vault cannot reach PyPI, and only `--suppress-warnings` skips that request (checked with a local stand-in API and PyPI unreachable; the output follows either way). Whether to add that flag is still open.
