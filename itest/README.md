# itest

The rewrite's backbone integration suite. It runs the real engine, the real vault agent and supervisor in-process, the real `plugin.wasm` files, and host-built daemons from `plugins/*`. Touch ID, the Secure Enclave, the VM boundary, every internet service, GitHub releases, and tool downloads are faked. The suite needs no network.

Every file here is built only with `-tags fakes`.

## Run

```
go vet -tags fakes ./itest/...
go test -race -count=1 -tags fakes -timeout 20m ./itest/...
```

`TestMain` builds each plugin once per run (`make -C plugins/<id> DIST=<tmp>/<id>`), builds host daemons, builds CLI stand-ins, and starts local tool servers. Builds are cached only for that process. The Git scenario skips clearly when `git` is missing.

## Harness

`NewHarness(t)` starts a fresh engine in a temporary directory:

| Field | Role |
|---|---|
| `Engine` | real `core/engine` |
| `Bio` | scripted Touch ID; `Requests()` records the reason text |
| `Prompt` | scripted native prompt and recovery code |
| `Sealer` | software Secure Enclave; `SimulateEnrollmentChange` drops the key |
| `Hyper` | fake VM that runs the real guest agent and supervisor |
| `Inet` | `core/fakes/internet` (DNS, Entra, ARM, AKS, GitHub, DigitalOcean, Linode) |
| `Clock` | injected vault clock |
| `Root` | engine data directory |

Helpers:

- `Approve(n)`, `Setup`, `CreateVault`, `Unlock`, `CreateAndUnlock`
- `CreateVault` runs `Setup` first when the installation is not set up, then scripts the Touch ID approval Create needs.
- `Dist(id)`, `PluginSource`, `InstallPlugin` (local-folder source, same layout as a GitHub release)
- `View`, `Event`, `Click`
- `Audit`, `Rules`, `Export`
- `ChannelFiles`, `DialChannel` (TLS, optional client certificate)
- `WaitUntil` (20 ms ticks, 30 s guard)

`NewMCPEngine` adapts the real engine to `mcp.Engine`. It takes the paired app name from the MCP server, emits `approval.pending` before Touch ID, and `approval.done` when Touch ID returns. Bridge scenarios use `bridge.Memory` and `cv.ui.v1` messages.

## Scenarios

| Test | What it checks |
|---|---|
| `TestScenarioCreateUnlock` | Create `prod`; unlock with Touch ID yes, then no, then timeout; assert the recorded reason text. |
| `TestScenarioInstallHello` | Install Hello from a local folder; refuse a changed asset, a missing checksum, and a mismatched repository. |
| `TestScenarioHelloTab` | Check calls the daemon over control; the TLS channel echoes with the client certificate; refused without it; refused when locked. |
| `TestScenarioLockChannel` | Lock while a channel is open cuts the pipe and writes `channel.close`. |
| `TestScenarioAskHostsNamesEveryHost` | Hello with `networkRules.dynamic` asks for 3, 13 (one unrelated among cluster names) and 2 to 64 addresses, and with a 512-character reason. A short list is one Touch ID naming every address. A longer one is listed in full in the app's review window (fake `Prompt`), then one Touch ID names the count and the same fingerprint; Cancel there, or a refused Touch ID, adds nothing. Without the window, the list is asked in parts that each name their addresses. 65 addresses are refused. |
| `TestScenarioAskHostsSecondPartRefused` | Without the review window, refusing the second part keeps only the first part's addresses, and the plugin is told which ones. |
| `TestScenarioUpdateHost` | A Hello 0.1.1 release adds `example.com`; the plan lists only that host; cancelling Touch ID keeps 0.1.0 and the old rules. |
| `TestScenarioRemovePlugin` | Remove GitHub CLI and Hello: tools, sign-ins, exports, and rules are gone; audit records `plugin.remove`. Destroying `prod` also removes that vault's Hello export. |
| `TestScenarioAzureCLI` | Device-code sign-in against fake Entra; list AKS across both fake subscriptions; add and remove kubelogin from the tab. |
| `TestScenarioKubernetes` | Sign in to Azure, DigitalOcean, and Linode; add `aks-prod`, `doks-lab`, and `lke-dev` from live cloud APIs; Network activity credits those calls to Kubernetes. HTTP, a watch `ADDED` event, and exec bytes go through the kubectl channel. The fake API rejects a missing or wrong token. |
| `TestScenarioGit` | Clone, fetch, and push through the proxy to a fake GitHub smart-HTTP server; token only for matching hosts; 401 becomes 403; push stays denied until allowed. |
| `TestScenarioGitHubCLI` | Device-code sign-in against fake GitHub; Git then reads that token inside the same vault. |
| `TestScenarioCloudTokens` | DigitalOcean and Linode tokens go through `askSecret`; Linode shows both the account and `lke-dev`; the token string is absent from host-call responses delivered to plugin.wasm, views, logs, audit, and the whole engine root. |
| `TestScenarioExports` | Per-vault kubeconfigs for `prod` and `staging`; shared file rebuilt by merge; names with `..` or `/` refused; files `0600`, folders `0700`. |
| `TestScenarioMCP` | Pair over in-memory stdio; list vaults while locked; `unlock_vault` shows the paired name and reason; `lock_vault`; MCP off refuses calls. Tool names are exactly the six MCP tools. |
| `TestScenarioGitExportFromData` | A Git release whose plugin.wasm tries every same-line-header, trailing-comment, quoting, upper-case, continuation, byte-order-mark and shared-include git config spelling through `export`, then `gitConfig` data whose values try to end their line, and a merge returning a dangerous shared file. Every raw text is refused and audited; git's own `config --list` of every file under `exports/git` shows only the keys the app writes; the shared file is the app's. "Use on this Mac" from plugin.wasm needs Touch ID; off does not. |
| `TestScenarioHostileWasm` | Engine install of `hostile-go.wasm` fails at start and writes `plugin.install` and `plugin.start.failed`. A vault that still has that broken plugin unlocks, and Hello on the same vault still answers. The same module, loaded in wasmhost, has file and network attempts refused; `spin` hits the time limit; `hog` hits the memory limit. |
| `TestScenarioTemporaryRule` | A host is refused, reachable while a rule the user added lasts, and refused again after; the end cuts the live tunnel |
| `TestScenarioEgress` | CONNECT to a host outside the rules returns HTTP 403 and the JSON refusal body. A live GitHub tunnel stays open until Block, then that same connection ends. Unblock needs Touch ID. |
| `TestScenarioRecovery` | After a simulated new fingerprint, both vaults return with the recovery code from the fake native prompt. |
| `TestScenarioBridge` | `vault.create` is refused until `setup.start`; then create, unlock yes/no/timeout, and install through `core/bridge` with `bridge.Memory`. |
| `TestScenarioBridgeParity` | A cancelled new-recovery-code sheet keeps the old code; recover returns `{recovered: true, vaults: n}`; fingerprint change and a wrong code map to the UI sentences; `plugin.update` applies a Hello release that adds `example.com:443`. |
| `TestScenarioMCPApproval` | MCP `unlock_vault` on a locked vault pushes `approval.pending` `{vault, app, reason}` then `approval.done` `{vault}` on the bridge. A why of `build because Cursor asked` still names the paired app. An already-open vault emits neither event. |
| `TestPlanScenariosHaveTests` | Fails if any plan scenario has no `TestScenario*` function. |

## Real and faked

Real: engine, vaults, rules, installer, wasmhost, channels, exports, egress, audit, control, MCP server, UI bridge, guest agent, guest supervisor, plugin.wasm, plugin daemons, `git` on the Mac.

Faked: Touch ID (`core/fakes/biometric`), Secure Enclave (`core/fakes/sealer`), VM (`core/fakes/vm`), internet (`core/fakes/internet`), native prompt (`core/fakes/prompt`), GitHub tool releases and kubectl/PyPI sources, CLI stand-ins on `PATH` (`az`, `gh`, `doctl`, `linode-cli`, `kubectl`, `kubelogin`).

`github.com` git smart-HTTP is served by `git http-backend` behind the fake internet dialer, because the fake GitHub git handler is an advertisement, not a repository. Device-flow paths still go to the fake internet. The AKS mux accepts the vault token, forwards namespaces and watch to the fake API, and answers exec upgrades, which the fake AKS server does not implement.

Daemons in `dist/` are linux binaries. The harness sets `engine.Config.DaemonFile` to host builds, the same hook `core/engine` tests use.

## Release install

`TestReleaseInstallGitHub` (tags `fakes,ghrelease`) installs each official plugin (kubernetes, azure-cli, github-cli, git, digitalocean, linode) from its published GitHub release instead of a local folder. Run it by hand from the Actions tab: workflow `test-release-install` (`workflow_dispatch`, `ubuntu-24.04`, amd64).

```
go test -tags fakes,ghrelease -count=1 -timeout 20m -run '^TestReleaseInstallGitHub$' -v ./itest/
```

- The release files are the ones under test. `cvplugin.yaml`, `plugin.wasm` and the daemons come from `https://github.com` through `releases.GitHub` and go through `Engine.Plan` then `Engine.Install`, with the installer's own SHA256SUMS, manifest-digest, tag, repository-id pin and immutable-release checks. With `ghrelease`, `TestMain` builds no plugin dist.
- Touch ID is scripted (`h.Approve`). That is the only intended difference from a person installing in the release app.
- On Linux amd64/arm64 the engine pushes the release's own `linux-<arch>` daemon (no `DaemonFile` substitution), and the test checks that file against the stored SHA256SUMS. Elsewhere (macOS) the linux daemons cannot run, so host-built daemons are substituted and the log says `FALLBACK`.
- Each plugin must show its daemons running and its signed-out tab. A `plugin.wasm` with one flipped byte (a wrapped transport, following GitHub's redirect to its asset host) must be refused with a checksum error before anything is written.
- Tool downloads (kubectl, az, gh, doctl, ...) stay on the harness fakes. This tier tests the plugin release path; `itest/live` covers the real tool sites.

Environment: `CV_RELEASE_REPO` (`owner/name`, default `dlebee/credential-vault`), `CV_RELEASE_REPO_ID` (pin for another repository; looked up when unset), `CV_RELEASE_TAGS` (`id=tag,...`, default each plugin's latest `plugins/<id>/v<semver>`), `CV_RELEASE_REQUIRE=1` (a plugin with no release fails instead of skipping), `GITHUB_TOKEN` (sent to `api.github.com` only, for the rate limit). The official ids are reserved for `github.com/dlebee/credential-vault`, so the installer refuses them from any other repository (repository and publisher checks); the override mainly matters with `CV_RELEASE_TAGS`.

`TestReleaseInstallFakeGitHub` runs the same code against `core/fakes/releases` serving this checkout's `make dist` folders. It is the offline check of the test itself and is not part of the workflow.

## Decisions

- Plugin installs use `releases.LocalFolder`, matching the development catalog source.
- The Azure CLI tab lists subscriptions. AKS names appear when Kubernetes discovers clusters, which is what the Azure tab itself says.
- The `az` stand-in talks to fake Entra and fake ARM through `HTTPS_PROXY` and `SSL_CERT_FILE`. kubed lists AKS live through its own proxy.
- Kubernetes cloud discovery uses the owner's decision in `plugins/kubernetes/cvplugin.yaml`: static rules for `login.microsoftonline.com:443`, `management.azure.com:443`, `api.digitalocean.com:443`, and `api.linode.com:443`.
- Guest directories and, when `t.TempDir()` is too long for a unix socket, the engine root live under `/tmp`.
- Waits poll with ticks of 20 ms or less. The injected clock is available for vault timers.

## Open issues

- `core/engine.Engine.ListVaults` is `ListVaults() ([]Vault, error)`. `core/mcp/engine.go` `Engine` requires `ListVaults(context.Context) ([]mcp.VaultInfo, error)`. `itest/mcpengine.go` adapts the real engine.
- `core/fakes/internet` git smart HTTP is not a packfile, and the fake AKS API has no exec upgrade. Both are muxed in `itest/mux.go`.
- The guest supervisor does not put `HOME` in a daemon environment. kubed therefore cannot see DigitalOcean or Linode sign-in files by itself. `itest/standin/doctl` and `itest/standin/linode` find those files in the guest directory and call the plugin stand-ins.
- Dist daemon assets are linux binaries and cannot run on the test host. `Config.DaemonFile` substitutes host builds.
- `core/wasmhost/testdata/hostile-go.wasm` exports `try_fs`, `try_net`, `spin`, and `hog`, and does not export `start` or `ui`. Engine install therefore fails at `start`. `TestScenarioHostileWasm` loads that module with `wasmhost` and calls those exports through `wasmhost.CallExport` so the file, network, memory, and time limits are asserted on the real sandbox.
- The git tool resolver looks for an asset named `git`; other GitHub tools use `{tool}_{version}_linux_{arch}.tar.gz`. The combined tool server publishes both names.
- Host-call responses are observed through `wasmhost.ObserveHostReplies` in `core/wasmhost/observe_fakes.go`. The call site is one line in `(*Plugin).answer` in `core/wasmhost/abi.go`: `noteHostReply(msg, reply)`. A release build links the empty stub in `observe_nofakes.go`; the hook, mutex, and method lookup exist only with `-tags fakes`.
