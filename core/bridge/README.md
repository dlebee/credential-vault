# bridge

UI bridge between the Preact UI and `core/engine`. The shipped macOS app
shows the UI in Wails windows and carries these messages as Wails raw
messages (lab e22: no local web server, no ports). This package is
the transport-independent part.

```bash
go test -race -count=1 ./core/bridge/
go test -race -count=1 -tags fakes ./core/bridge/...
```

## Protocol `cv.ui.v1`

One JSON object per message. Unknown fields, duplicate keys, trailing
data, and messages larger than 1 MiB are refused.

UI → app:

```json
{"id": "1", "cmd": "vault.unlock", "args": {"vault": "prod"}}
```

App → UI, answer:

```json
{"id": "1", "ok": true, "result": {"vault": "prod", "state": "open"}}
{"id": "1", "ok": false, "error": "Not approved. Nothing was changed."}
```

App → UI, push:

```json
{"event": "vault.changed", "data": {"vault": "prod", "state": "open", "until": "…", "time": "…"}}
```

`args` may be omitted; it is then `{}`.

### Commands

| Command | Engine / store | Args |
| --- | --- | --- |
| `vault.list` | `ListVaults`, `ToolUses` | `{}`. The vaults are in the person's order. `uses` says which vault `az`, `gh` and `wrangler` use now (`{plugin, tool, vault, over}`), and `git` and `ssh` per host that two open vaults share (`for`) |
| `vault.order` | `SetVaultOrder` | `vaults`, every name in the new order |
| `setup.start` | `Setup` | `{}` (the recovery code is shown and checked in native sheets) |
| `vault.create` | `CreateVault` | `name`, optional `memoryMB`, `cpus`, `unlockFor` |
| `vault.unlock` | `Unlock` | `vault`, optional `duration`. The prompt says "Unlock vault prod", and "for 30 minutes" when a duration is given |
| `vault.keepOpen` | `KeepOpen` | `vault`, optional `duration` (default `15m`) |
| `vault.lock` | `Lock` | `vault` |
| `vault.destroy` | `Destroy` | `vault` |
| `vault.destroyAll` | `DestroyAll` | none |
| `vault.recover` | `Recover` | `{method, paced?}`: the new unlock method, which replaces every current one (the code is typed in a native prompt; steps arrive as `unlock.step`, with `approve` for the code); result `{recovered: true, vaults: n}` |
| `vault.newRecoveryCode` | `NewRecoveryCode` | none (show and check in native sheets) |
| `vault.configure` | `Configure` | `vault`, optional `unlockFor` (`1m`/`4m`/`15m`/`1h`/`8h`), `memoryMB`, `cpus` |
| `plugin.catalog` | built-in official list | `{}` |
| `plugin.installed` | `Installed` | `vault` |
| `plugin.plan` | `Plan` | `vault`, `owner`, `repo`, optional `path`, `tag`, `folder`, `variables` |
| `plugin.install` | `Install` | `planId`, optional `optional`, `variables`. The prompt quotes the plugin's display name, gives its id, and says where it comes from when that is not the official repository |
| `plugin.remove` | `Remove` | `vault`, `plugin` |
| `plugin.checkUpdate` | `NewestVersion` | `vault`, `plugin`, `now` (optional); result `{update}`: whether a newer release is out. Read at most as often as `settings.catalog.checkUpdates`, or at once with `now`; `true` with `never` and for a folder install, where nothing can be compared |
| `plugin.update` | `Update` then `Install` when the update needs approval | `vault`, `plugin`, optional `planId`; result `{updated, newHosts, newTools, newDaemons, newExports, newChannels, newSources, dynamic, planId, version}`. An update that asks for anything new takes two calls: the first changes nothing and answers `updated: false` with what is new and a `planId`; the second, with that `planId`, applies the release that was shown. Its prompt says how much is new: "Update git in vault prod: 2 new addresses, 1 new tool. It also adds 1 program in the vault" |
| `plugin.updateAll` | `NewestVersion` and `Update` for each, then `UpdateAll` | `vault`, optional `planId`; result `{planId, updates, failed}`. The first call changes nothing: `updates` is every plugin with a newer release (`plugin`, `name`, `from`, and what `plugin.update` answers), without those from a folder. The second, with that `planId`, asks for one approval that names them all, applies that list, and answers with what was updated. `failed` is `{plugin, name, error}`; one that fails does not stop the others |
| `plugin.view` | `PluginView` | `vault`, `plugin` |
| `plugin.event` | `PluginEvent` | `vault`, `plugin`, `event` (`cv.plugin.v1` ui params) |
| `rules.list` | `Rules` | `vault` |
| `rules.block` | `Block` | `vault`, `host` (`host:port`) |
| `rules.unblock` | `Unblock` | `vault`, `host` |
| `rules.add` | `AddRule` | `vault`, `host`, `minutes` (0: until removed) |
| `rules.remove` | `RemoveRule` | `vault`, `host` |
| `vault.processes` | `Processes` | `vault`. The task manager: services, plugin.wasm, daemons (state, PID, uptime, restarts, last exit, recent daemon output) and `problem` for the banner |
| `system.fileLimit` | `FileLimiter.State` | none. macOS's open-file limit for new processes (launchd's `maxfiles`): `soft`, `hard`, `always` (boot setting installed), `recommended`, `default` |
| `system.setFileLimit` | `FileLimiter.Set` / `Restore` | `mode` (`session` until restart, `always` at every boot, `off` to put back) and `value` (1024–65536). macOS asks for an administrator password; no timeout |
| `activity.network` | `Activity` | `vault`, optional `since` (RFC3339) |
| `activity.audit` | `Audit` | `vault`, optional `plugin`, `kind`, `since`, `until`, `limit` |
| `settings.get` | settings store | `{}` |
| `settings.general` | settings store | `lockOnSleep`, `startAtLogin`, `menuBar`, `appearance`, `maxUnlock` |
| `settings.buddy` | settings store | buddy fields |
| `settings.integrations` | settings store | `onePassword`: `on`, `account` (sign-in address or ID, may be empty). On is refused where the app cannot read from 1Password |
| `settings.catalog` | settings store | update and developer-folder fields |
| `mcp.state` | `core/mcp` pairings | `{}`; result `{enabled, showVaultNames, apps:[{name, created, lastUsed}]}` |
| `mcp.setEnabled` | `Pairings.SetEnabled` | `enabled` (turning on asks Touch ID) |
| `mcp.setShowVaultNames` | `Pairings.SetShowVaultNames` | `show` |
| `mcp.pair` | `Pairings.Pair` then native `ShowPairingCode` | `name`; result `{shown: true}` |
| `mcp.unpair` | `Pairings.UnpairName` | `name` |
| `loginbox.state` | `LoginBox.Available` | none |
| `loginbox.open` | `LoginBox.Open` | `vault`, `plugin`, `url` (https), `code`, `title` |
| `loginbox.close` | `LoginBox.Close` | none |

Durations are Go duration strings (`15m`, `1h`). Times on the wire are RFC3339.

`plugin.plan` keeps the installer's `InstallPlan` in the bridge and returns
a `planId`. The verified release bytes never cross the bridge. `plugin.install`
consumes that id.

Folder installs are refused unless `settings.catalog.developerFolder` is on.

### Events

| Event | When |
| --- | --- |
| `vault.changed` | unlock, lock; and with state `listed` after setup, create, destroy, destroy all, recover, a new order and when a tool uses another vault, so every window reloads its vault list |
| `install.progress` | during plugin.plan, plugin.install and plugin.update: phase download (item, done, total bytes), approve (downloads checked, Touch ID next), transfer (into the vault), done |
| `vault.reminder` | unlock window reminder |
| `plugin.view` | plugin view should be reloaded |
| `activity.tick` | an open vault, on the activity interval |
| `rules.changed` | A temporary rule ended or an app's rule was approved (`vault`) |
| `approval.pending` | Touch ID started by an MCP app (`vault`, `app`, `reason`) |
| `approval.done` | that MCP Touch ID prompt ended (`vault`) |
| `settings.changed` | `settings.general` or `settings.buddy` saved: the whole settings, so every window (the buddy too) follows at once |
| `loginbox.changed` | the login box opened or closed (`available`, `open`, `vault`, `plugin`) |

## API

```go
b, err := bridge.New(bridge.Config{
    Core:     eng,            // *engine.Engine
    Settings: store,          // nil uses memory defaults
    Catalog:  catalog,        // nil uses OfficialCatalog
    Pairings: pairs,          // core/mcp; nil makes mcp.* fail
    Prompt:   prompt,         // shows the pairing code
})
err = b.Attach(transport)     // Transport: Send + SetReceive
b.Receive(msg)                // the transport calls this
err = b.Close()
```

`Transport` is implemented later by the macOS app with
`WKScriptMessageHandler`. Tests use `bridge.Memory`. Playwright uses
`core/bridge/wstest`, which is compiled only with `-tags fakes`.

## Secrets

`askSecret` is a native prompt. It is not a bridge command. Disk keys
never cross. Plugin `askSecret` values never cross.

The recovery code never crosses this bridge. `setup.start` shows and
checks it in native sheets and returns `{done:true}`. `vault.create`
returns `Finish setup first` while setup is not done, and never shows a
recovery code. `vault.newRecoveryCode` shows and checks a new code in
native sheets and returns `{shown: true}`. A cancel keeps the old code.
`vault.recover` asks for it in a native prompt and returns
`{recovered: true, vaults: n}`.

The MCP pairing code never crosses this bridge. `mcp.pair` shows it in
a native sheet (`ShowPairingCode`) and returns `{shown: true}`. A cancel
unpairs the app.

Commands that wait on the person (`vault.recover`, `vault.newRecoveryCode`,
`mcp.pair`, and anything that asks Touch ID) have no bridge timeout.
They end when the user acts. Other commands time out after 2 minutes.
Tests may set `Config.CommandWait` to a short value.

Durations on the wire use the short form (`15m`, `1h`, `8h`), never
Go's `15m0s`.

A key invalidated by a fingerprint change is shown as
`Your fingerprints changed, so Touch ID can no longer open your vaults. Use Recover vaults with your recovery code (Settings, Recovery).`
A wrong recovery code is shown as
`That recovery code does not match this Mac.`

## Decisions

- Command names are dotted (`vault.unlock`), matching the plan's
  `bridge.call("vault.unlock", …)` sketch. The envelope is
  `{id, cmd, args}` as this brief asked, not JSON-RPC.
- Args are decoded with unknown fields refused. Names follow the vault
  and plugin slug rules. Errors returned to the UI are short sentences.
- The words of an approval prompt are never an argument. The bridge
  writes them from the arguments it has checked, so the page cannot make
  a prompt say something else; a `reason` argument is refused like any
  unknown field.
- The engine has no settings store. General, buddy, and catalog
  developer-folder live here. MCP state is read from `core/mcp`, not
  from the settings file. `settings.paired` is gone. `lockOnQuit` is
  gone: vaults always lock on quit. An older settings file that still
  has those fields loads; unknown fields are ignored.
- `settings.general` and `settings.buddy` re-apply `maxUnlock` and
  `remindBefore` through `SetUnlockLimits`.
- `plugin.update` asks Touch ID when the update asks for anything new, and only after the page was told what is new.
  A plugin that is already current returns `{updated: false}`.
- Hello is not in the catalog.
- The catalog ids (`kubernetes`, `azure-cli`, `github-cli`, `git`, `digitalocean`, `linode`, `wrangler`, `ssh`, `kevaso`, `kevaso-admin`) belong to `OfficialRepository` (`github.com/dlebee/credential-vault`). The installer refuses those ids from any other repository, including a development folder whose manifest names a different repository.
- Activity ticks are produced by the bridge. The engine event channel
  does not carry them.
- Standard library only. The test WebSocket is a small RFC 6455
  implementation, not a third-party module.
- At most four commands run at once; extras wait in a queue of 32, then
  are refused. A too-large reply keeps the id when it could be parsed.

## Open issues

- `rules.setVariable` is an engine method the UI will need; it is not
  in this brief's command list.
- `FileSettings` has no file lock. One process should own the directory.

## Shells

`vault.setShells {vault, allow}` turns the per-vault switch (Touch ID to turn on). `shell.open {vault, cols, rows}` returns `{id}`; `shell.input {vault, id, data}` (base64), `shell.resize {vault, id, cols, rows}`, `shell.close {vault, id}` and `shell.list {vault}` act on it. Output is pushed as `shell.output {vault, id, data}` (base64) and the end as `shell.exit {vault, id, code}` (`-1` when the vault locked, shells were turned off, or the page closed it). `vault.list` carries `shells` per vault. What is typed or printed is never logged or audited.

## Login box

`loginbox.*` drive the throwaway login box (core/ports/loginbox,
apps/macos/loginbox): a separate VM with only a browser, opened on a
device-code sign-in page with the code pinned on top. It is an option next
to the link, never required. One box is open at a time. It closes when the
person closes its window or presses Cancel in it, when the plugin's view no
longer shows the code, when the vault locks, and after 15 minutes. Every
open and close is pushed as `loginbox.changed` with `{available, open,
vault, plugin}`.

