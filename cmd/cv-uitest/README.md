# cv-uitest

Test-only harness for Playwright. It starts a fresh credential-vault engine
on fakes, wraps it in `core/bridge`, and serves the UI plus `/bridge` through
`core/bridge/wstest`. Every file is built only with `-tags fakes`. A release
`go build ./cmd/cv-uitest` compiles nothing.

```bash
go vet -tags fakes ./cmd/cv-uitest/
go test -race -count=1 -tags fakes ./cmd/cv-uitest/...
go run -tags fakes ./cmd/cv-uitest -ui ui/e2e/fixtures/smoke -seed empty
```

The first stdout line is `CV_UITEST_URL=http://127.0.0.1:<port>`. Keep stdin open: the process exits when stdin closes, so a dead parent cannot leave it running. SIGINT and SIGTERM close the bridge, the wstest server, and the engine, then exit. If shutdown is still running after 2 seconds, the process exits anyway.

## Flags

| Flag | Meaning |
| --- | --- |
| `-ui <dir>` | Directory of UI files. Required unless `-seed-to` is set. |
| `-seed <name>` | Starting state. Default `empty`. |
| `-addr` | Must be `127.0.0.1:0`. |
| `-plugins <dir>` | Plugin source tree. Default `<repo>/plugins`. |
| `-seed-to <dir>` | Seed into this empty directory, write `cv-uitest-snapshot.json`, and exit. |
| `-from <dir>` | Copy this snapshot into a fresh `/tmp` root, restore the fake enclave and open vaults, and serve. Touch ID scripts and the fake clock start fresh. |
| `-tag <value>` | Optional. Left on the process command line so a test run can `pgrep` the servers it started. |

## Seeds

| Name | State |
| --- | --- |
| `empty` | Not set up. No identity and no vaults. |
| `setup-done` | Setup finished. No vaults. |
| `two-vaults` | Setup first, then `prod` open with Kubernetes, Git, and Azure CLI installed. `staging` locked. |
| `all-plugins` | Setup first, then every catalog plugin installed on `prod` and signed in against the fakes. One AKS cluster is added. |
| `recovery` | Setup first, then `prod` and `staging` exist; the fake sealer key is invalidated. |

## Control API

Loopback only, on the same origin as the UI, under `/__test/`.

| Method | Path | Body / result |
| --- | --- | --- |
| GET | `/__test/health` | `{ok, seed}` |
| POST | `/__test/touchid` | `{"answer":"approve"\|"cancel"\|"timeout"}` |
| GET | `/__test/touchid` | Reasons Touch ID was asked with |
| POST | `/__test/secret` | `{"token":"…"}` or `{"cancel":true}` for `askSecret` |
| POST | `/__test/recovery` | `{"code":"…"}` or `{"cancel":true}` |
| GET | `/__test/prompt` | Recovery codes shown at create, MCP pairing codes shown in the fake sheet, and secret dialogs |
| POST | `/__test/clock` | `{"advance":"13m"}` |
| POST | `/__test/nobiometry` | `{"on":true}` acts like a Mac with no usable Touch ID; `"invalidate":true` also drops the current key |
| POST | `/__test/nopassword` | `{"on":true}` acts like a Mac with no login password: the Mac password method cannot be set up or used |
| GET | `/__test/channels?vault=&plugin=&channel=` | Channel listen address |
| POST | `/__test/github/approve` | Completes the fake GitHub device flow |
| POST | `/__test/entra/approve` | Completes the fake Entra device flow |
| POST | `/__test/cloudflare/approve` | Completes the fake Cloudflare device flow |

Touch ID and the native prompts wait until an answer is scripted, so a
scenario can assert the waiting state and then supply the answer.

## Decisions

- Same fakes as the plugin engine tests: biometric, sealer, in-process VM
  with the real guest agent, `core/fakes/internet`, fake tool sources, and
  fake GitHub releases built from each plugin `dist/`.
- Linux daemon assets cannot run on the Mac. Host-built daemons are pushed
  through `engine.Config.DaemonFile`. Stand-in CLIs sit on `PATH`.
- `core/bridge/wstest.Start` does not expose its mux. This process listens
  on `127.0.0.1:0`, serves `/__test/`, and reverse-proxies every other path
  (including the `/bridge` WebSocket) to wstest.
- The harness opens `core/mcp` pairings and passes them, with the fake
  prompt, to the bridge so `mcp.*` commands work. Pairing codes are
  recorded by the fake prompt and returned by `GET /__test/prompt`.
  They never cross the UI bridge.
- Unlock limits from the settings file are applied with
  `engine.SetUnlockLimits` after the engine starts.
- Engine roots live under `/tmp` so unix channel sockets stay inside
  darwin's `sun_path` limit.
- GitHub tool assets for Git are published under the default
  `{tool}_{version}_linux_{arch}.tar.gz` pattern so one `toolsrc.Resolver`
  can lock Git and the other GitHub-sourced tools together.
- `az`, `doctl`, and `linode-cli` on `PATH` are dispatch scripts: Kubernetes
  discovery and the cloud plugins need different stand-ins for the same
  binary name.
- Playwright builds this binary once and spawns it directly. `go run` left
  the compiled child alive after the parent was killed. Shutdown waits at
  most 2 seconds, and stdin EOF is treated as a stop so an orphan exits.
- Global setup seeds each named state once with `-seed-to`. Each test
  starts with `-from` that snapshot. The process copies the snapshot into
  its own `/tmp` root; tests never share a live engine directory.
- Snapshot copies drop remembered channel TCP ports so each restore binds
  free ports. Git and Kubernetes otherwise fail with "address already in
  use" when two tests restore the same seed at once.
- Plugin builds live in `/tmp/cv-uitest-plugin-cache`, not under `TMPDIR`.
  Each Playwright server still gets a private `TMPDIR` for tool fetches.
- Restore compiles installed `plugin.wasm` files in parallel as soon as the
  snapshot path is known, overlapping plugin-cache setup and the private
  copy, so unlock starts plugins from a warm wazero cache.
- A fresh two-vaults or all-plugins seed compiles the built plugin.wasm
  files in parallel before unlock for the same reason.
- Compiled plugin modules are kept in a per-run directory. Playwright
  global setup creates that directory under its own temp dir and passes
  `CV_UITEST_WAZERO_CACHE`. The Go tests do the same. A lone cv-uitest
  process uses `os.UserCacheDir()/cv-uitest`. The fakes-only
  `wasmhost.UseCompilationCacheDir` installs that cache; a release
  wasmhost build has no such function and no environment lookup.

## Open issues

- `core/bridge/wstest.Start` (`core/bridge/wstest/server.go`) builds its own
  `http.ServeMux` and does not accept extra handlers, so `/__test/` cannot
  be registered on the wstest server. The reverse proxy is the workaround.
- `guest/supervisor.buildEnv` (`guest/supervisor/env.go`) copies `PATH` and
  `SSL_CERT_FILE` but not `CV_GH_BIN`, `CV_DOCTL`, `CV_LINODE_CLI`, or
  `CV_LINODE_STANDIN_NET`. Stand-ins therefore have to be on `PATH`.
- `toolsrc.Resolver` has one `AssetPattern` for every GitHub tool
  (`core/ports/toolsrc/resolve.go`). Git's plugin engine test sets
  `AssetPattern: "git"`. This harness publishes default-pattern asset names
  instead.
- `docs/rewrite/screens/support.js` is referenced by the approved screens
  and is not in that directory. Compare still opens the HTML files.
