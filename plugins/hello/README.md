# Hello plugin

Development only. Hello is never shipped, never listed in the catalog, and never part of an app release. It exists so the plugin system can be built and tested, and it is the pattern the six real plugins copy.

Hello has one daemon (`hellod`), one TLS TCP channel (`api`), one unix channel (`secret`) for `askSecret`, and a tab. `plugin.wasm` runs sandboxed in the app. `hellod` runs in the vault.

## Layout

```
plugins/hello/
├── cvplugin.yaml          source manifest; asset digests are placeholders
├── Makefile               writes dist/ the way a GitHub release is laid out
├── wasm/                  plugin.wasm (Go, wasip1, Extism ABI)
├── hellod/                daemon (linux in the vault; darwin for tests)
└── dist/                  build output, gitignored
    ├── cvplugin.yaml      same manifest with real sha256 digests
    ├── plugin.wasm
    ├── hellod-linux-arm64
    ├── hellod-linux-amd64
    └── SHA256SUMS
```

The module is `github.com/dlebee/credential-vault/plugins/hello`. It replaces the app module with `../..` so tests can load `core/wasmhost` and parse with `spec/manifest` and `spec/components`. `plugin.wasm` depends on `github.com/extism/go-pdk` v1.1.3.

## Build

```
cd plugins/hello
make
```

`make` writes `dist/` with `-trimpath` and `-buildvcs=false`. The same inputs produce the same bytes. `SHA256SUMS` lists every other file in `dist/`.

Install from that folder is a development setting of the app, off by default.

## What it does

`start` stores the `api` channel address and client-certificate paths, then calls the daemon:

```json
{"method":"daemon","params":{"daemon":"hellod","call":{"jsonrpc":"2.0","id":1,"method":"ping"}}}
```

The host call is a full JSON-RPC request on `cv` (`extism:host/user`). After a successful ping the plugin sends an `audit` notification with event `pinged` and one `info` log line.

`ui` returns a component tree: a `status` (`ready` or `warning`) with the daemon reply, a `heading`, a `copyLine` with the curl command for the channel, and a **Check again** button. Check returns a busy view at once, asks hellod to `check`, and hellod notifies `checkDone` when the ping finishes. The app delivers that as `ui` `notify` and reloads the tab. **Fetch GitHub** asks hellod to `GET https://api.github.com/user` through `HTTPS_PROXY`. **Fetch other** uses `example.com`, which has no rule. **Ask secret** calls `askSecret`; the typed bytes go to the `secret` channel and the view shows `delivered` or `cancelled`. plugin.wasm never sees the value or anything derived from it. **Export** writes `hello/<vault>.txt`; merge rebuilds `hello/all.txt`.

`hellod` reads `CV_VAULT`, `CV_CONTROL_SOCKET`, `CV_CHANNEL_API_SOCKET`, `CV_CHANNEL_SECRET_SOCKET`, and `CV_DATA_DIR`. It keeps the ping count in `CV_DATA_DIR/state.json`. Control is newline-delimited JSON-RPC 2.0: `ping` returns `{"pong":true,"vault":...,"time":...,"pings":...}` and `fetch` dials a host through the proxy. The secret channel protocol is a 4-byte big-endian length, then that many bytes; hellod then writes `ok\n` and closes. A fakes build (`-tags fakes`) appends received askSecret bytes to the file named by `CV_HELLO_TEST_SECRET_OUT`. A normal build has no such path. plugin.wasm cannot read that file. When `SSL_CERT_FILE` is set, `fetch` adds those certificates to the trust pool, because macOS Go does not read that variable. The API socket serves plain HTTP: `GET /` returns `hello from <vault>\n`. SIGTERM stops the listeners. The static rule `api.github.com:443` is what the engine egress tests allow and block.

## Tests

```
cd plugins/hello
go test -race ./...
```

The wasm test builds `plugin.wasm` into a temporary directory and skips with a clear message when `GOOS=wasip1` builds are unavailable. The dist test runs `make dist`.

## Decisions

- The source manifest keeps the sample placeholder digest `sha256:…`. The build writes real digests into `dist/cvplugin.yaml`.
- `plugin.wasm` imports `spec/protocol` for the JSON-RPC types. Those packages build for wasip1.
- The inner `daemon.call` is a complete request (`jsonrpc`, `id`, `method`), which `spec/protocol` requires.
- `copyLine` uses the component-set prop `value`.
- `hellod` listens on `CV_CONTROL_SOCKET` and answers there, as this plugin brief and the unit tests specify. Channel `api` is a unix socket the daemon listens on; the Mac sees a TLS TCP port.
- Control JSON-RPC is decoded with the standard library. The daemon does not import the app module.
- Hello declares a per-vault export and a shared export so the engine can test deferred merge.
- Nothing derived from an `askSecret` value reaches plugin.wasm or its view, including a hash. Fakes-tagged tests prove the daemon received the bytes through `CV_HELLO_TEST_SECRET_OUT`.

## Open issues

- `guest/supervisor` currently listens on `CV_CONTROL_SOCKET` and expects the daemon to dial. A daemon written to this brief listens instead. Integration with that supervisor needs one of the two sides to change.
- `plugin.wasm` keeps ping state in Extism vars. A new `Load` starts empty until `start`.
- The curl line does not quote paths. Paths with spaces would need quoting before a real plugin copied this.
