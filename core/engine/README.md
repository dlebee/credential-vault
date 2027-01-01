# engine

Wires vaults, rules, the installer, exports, egress, channels, control, and wasmhost into one process. The real app and the tests call `New` the same way. Tests pass fakes.

```bash
go test -race -count=1 -tags fakes ./core/engine/...
```

## API

```go
e, err := engine.New(engine.Config{
    Root:        root,
    Approver:    approver,
    Sealer:      sealer,
    Hypervisor:  hypervisor,
    Releases:    releases,
    Sources:     toolsrc,
    Prompt:      prompt,
    DialContext: dial,
    Resolver:    resolver,
    Clock:        clock,
    MaxUnlock:    8 * time.Hour, // 0 uses vaults.DefaultMaxUnlock
    ReminderLead: 2 * time.Minute, // 0 uses vaults.DefaultReminderLead
})

err = e.Setup(ctx) // shows and checks the recovery code in native sheets
created, err := e.CreateVault(ctx, "prod", vaults.Options{})
err = e.Unlock(ctx, "prod", "unlock prod", 0)
err = e.UnlockAfterApproval(ctx, "prod", reason, 0, afterApproval)
err = e.KeepOpen(ctx, "prod", 15*time.Minute)
err = e.Extend(ctx, "prod", reason, 5*time.Minute) // an app asked
err = e.Lock("prod")
err = e.Configure(ctx, "prod", vaults.ConfigureOpts{UnlockFor: &window})
err = e.SetUnlockLimits(time.Hour, 0) // reminderLead 0 turns reminders off
n, err := e.Recover(ctx)             // vault count after recovery
err = e.NewRecoveryCode(ctx, reason) // show and check, then commit

plan, err := e.Plan(ctx, src, "prod", nil)
err = e.Install(ctx, plan, installer.Choices{}, reason)
up, err := e.Update(ctx, "prod", "hello")
view, err := e.PluginView(ctx, "prod", "hello")
view, err = e.PluginEvent(ctx, "prod", "hello", protocol.UIParams{Kind: protocol.UIClick, ID: "check"})
rules, err := e.Rules("prod")
err = e.Block("prod", "api.github.com:443")
snap, err := e.Activity("prod", since)
entries, err := e.Audit("prod", audit.Filter{})
events := e.Events()
e.ApprovalPending("prod", "Cursor", reason)
e.ApprovalDone("prod")
```

`Unlock` asks vaults for the disk key (Touch ID), creates and starts the VM, waits until the guest agent answers, pushes installed tools and daemons, starts those daemons, then for each plugin opens channels, loads `plugin.wasm`, opens the control connection, and calls `start`. Egress is served on the VM proxy vsock port. The guest writes one identity line naming the daemon that owns the loopback proxy port before the CONNECT bytes. That label is accounting inside one vault, not a boundary between plugins.

`UnlockAfterApproval` is the same unlock. `afterApproval` runs when Touch ID returns (approved, refused, or cancelled), before the VM starts. `UnlockForApp` is `UnlockAfterApproval` with one more callback, `accepted`, which runs once when the request has become the vault's unlock and is about to ask the person. The MCP adapter calls `UnlockForApp` and emits `approval.pending`, with the paired app name from the pairing record, only from `accepted`: a request the engine turns away (another unlock under way, a vault already open) shows no banner. It emits `approval.done` from `afterApproval`, so the banner ends when the prompt ends rather than after VM boot.

`Lock` calls `stop` on every plugin, closes channels (they refuse while locked), stops the VM, and audits. Expiry and the reminder come from vaults events. `KeepOpen` passes through.

`Config.MaxUnlock` and `Config.ReminderLead` are passed to `vaults.Open`. The app reads them from general `maxUnlock` and buddy `remindBefore`. `SetUnlockLimits` re-applies both when those settings change. A zero `ReminderLead` at `New` uses the 2 minute default; `SetUnlockLimits(max, 0)` turns reminders off.

`Install` of an update on an open vault stops the running plugin, then pushes and starts the new one. `Recover` returns how many vaults the installation holds. `NewRecoveryCode` shows and checks the new code in the same native sheets as setup; a cancel keeps the old code. `ApprovalPending` and `ApprovalDone` emit `approval.pending` and `approval.done` for an MCP unlock prompt.

## Host calls

| Call | What the engine does |
|---|---|
| `daemon` | `control.Call` for that plugin's own daemons |
| `export` | The engine filters Kubernetes and Git bodies, then `exports.Put` writes the per-vault file. Shared merge runs after plugin.wasm returns from the outer call, serialized per plugin, and the merge result is filtered the same way. A refused body is not written. The vault audit log records `export.refuse`. |
| `askHost` | `rules.Ask` (Touch ID), then `egress.Recheck`. The grant applies to the asking plugin as a whole, so every daemon of that plugin may use the host. |
| `addTool` | optional tool of that plugin, Touch ID, resolve the lock, fetch into a private temp dir, guest push, then installer record and audit |
| `askSecret` | native prompt; the typed bytes go to a new channel pipe; plugin.wasm only sees `delivered` or `cancelled`. Delivered and cancelled are audited. With `Config.SecretBridge` on, the prompt has a button to choose an item of the password manager in the app's windows, and a reference typed there works too; either is approved by name and read by the bridge (`bridgesecret.go`); the entry then has `from`, and a read that fails is `askSecret.failed`. |
| `store` | per-vault, per-plugin JSON file, size-capped |
| `audit` / `log` | the vault audit log and a bounded log ring |

`PluginView` validates the tree with `spec/components`. An invalid tree becomes an error view.

## Wiring notes

- `guest/agent` listens on vsock 1031, connects to a plugin's daemons as soon as the control connection opens, accepts `daemon` / `start` / `stop` admin ops (including `plugin` on those lines), drains a tool/daemon body before an early error reply, and relays `HTTPS_PROXY` to the host.
- `guest/supervisor` gives each daemon its own `127.0.0.1` proxy port, can `Add` and `StopPlugin` after the first start, and copies `SSL_CERT_FILE` and `CV_HELLO_TEST_SECRET_OUT` when they are set. The agent listens on each port and labels egress from the port.
- `core/control.Connect` opens the plugin control connection at start, before the first call.
- `core/vaults.Log` returns the vault audit log so every package shares one writer. `Log` holds the manager lock while it opens that log.
- `Config.DaemonFile` lets tests push a host-built daemon. The real app leaves it nil and pushes the linux asset.

## Decisions

- Setup saves the shared sign-in and recovery code. No vault is created
  during setup. `CreateVault` before Setup returns `finish setup first`.
  The recovery code is shown and checked only in native sheets.
- A plugin that fails to start does not keep its vault locked: unlock records
  `plugin.start.failed` (with the error, cut to 300 bytes) and starts the others.
  Installing a plugin that fails to start records the same entry and returns the error.

- Removing a plugin has the vault's agent delete the plugin's data folder and
  its tool's sign-in, after the plugin's own `uninstall`. From a locked vault,
  or when that fails, it stays written down in `vaults/<vault>/removals.json`
  (with a MAC) and is done at the next unlock before any plugin starts; the
  vault's header says so until then. The removal is written down before the
  plugin leaves the installed list and crossed out again when the removal
  returns an error and the plugin is still installed, so only a plugin that
  really was removed loses its sign-in at the next unlock. Without a record
  that can be believed, that unlock clears what every plugin that is not
  installed left. The first unlock after the app update that brought this
  record does the same once, for vaults made before it.
- Removing a plugin, or destroying a vault, removes that vault's exported
  files. When other vaults still have the plugin, shared files are rebuilt
  with the merge of one that is open; when none is open, shared files are
  removed and come back the next time the plugin exports from one of them.

- The engine reconstructs `<root>/plugins/<vault>/<id>/<version>/` from the installer record. The installer does not export that path.
- askSecret params are `{daemon, channel, reason, label}`, and optionally `url`, `box` and `want`. `want: "ssh-private-key"` makes a password manager offer SSH keys first and look for a private key in the item; any other value is the same as none. `spec/protocol` has no type yet; a well-formed envelope is enough.
- askSecret delivery: the engine writes a 4-byte big-endian length and then the secret bytes on the channel pipe. The daemon reads exactly those bytes, writes `ok\n`, and closes. The engine returns `delivered` only after that ack. The value buffer from the prompt is zeroed after the write.
- askSecret audits `askSecret.delivered` and `askSecret.cancelled` with vault, plugin, daemon, channel, and label; for a secret from a password manager also `from` (its name, not the item's), and `askSecret.failed` when the read failed. The value and its length are not fields. Tests set `CV_HELLO_TEST_SECRET_OUT` so hellod writes the received bytes to a file the test reads; plugin.wasm only ever sees `delivered` or `cancelled`.
- `waitAgent` retries until the guest answers. A 30s timeout is only a failure guard.
- Tests build Hello with its Makefile and install from that folder. The fake VM runs the real agent and supervisor in-process. hellod is built for the host OS with `-tags fakes` so the secret sink exists only in tests.
- Daemon notifications become `ui` `notify` and a plugin view event. Shared export merge waits until plugin.wasm returns, because wasmhost refuses re-entry.
- `CreateVault`, `NewRecoveryCode`, and `Recover` show or ask for the recovery code through the prompt port. The code is not returned to the caller. `NewRecoveryCode` shows and checks the new code before committing it.
- `Recover` returns the vault count so the UI can say how many vaults came back.
- Test roots live under `/tmp` so unix channel sockets stay inside darwin's 104-byte `sun_path`.
- Hello's `fetch` trusts `SSL_CERT_FILE` so a darwin test daemon can verify the fake internet CA.
- Export format is recognised by plugin id, not a manifest field: `kubernetes` is a kubeconfig, `git` is a gitconfig. Other plugins write their files unchanged. The install plan already lists each export name so the screen can say the plugin writes files the user may feed to other tools.
- A kubeconfig is refused when it contains `exec`, `auth-provider`, `command`, or `cmd`, when a cluster server is not this plugin's channel on `127.0.0.1`, or when a certificate or key path is not under the data root. The port list is every vault's channel for that plugin, because shared `kube/config` names every vault.
- Git's exports are written by the app, never by plugin.wasm. The Git plugin sends data with the `gitConfig` host method; `export` from Git is refused and audited as `export.refuse`, and the reply says to update Git (Git 0.1.0 shows it as its tab status). `Installed` sets `Record.Notice` to "Update Git: this version of Credential Vault needs Git 0.2.0 or newer to set up git on this Mac." for an official Git older than 0.2.0, or one that sent git config text since it started; the app shows it on Git's tab with an Update button. The engine adds the vault, the git channel address it handed out and `Config.Helper`, checks every value with `core/gitconfig.Validate`, renders `<vault>.gitconfig` with `gitconfig.Render` and the shared `config` with `gitconfig.RenderShared` (Git's plugin.wasm is never asked to merge).
- Before either file is moved into place it is read twice (`gitexport.go`). A strict reader accepts only what the app writes: full-line comments, `[section]` or `[section "sub"]` with nothing after `]`, sections from a fixed list (`http`, `url`, `gpg`, `user`, `commit`; shared: `include`), `key = value` lines, no continuation lines, inline comments, control characters or byte-order mark. Then, when a real git is installed (never the macOS `/usr/bin/git` stub), `git config --file <tmp> --no-includes --list -z` reads it with a clean environment; listing runs no configured program and opens no include. Both readings must pass the allow list (`url.<127.0.0.1 URL>.insteadOf`, `http[.<127.0.0.1 URL>].proxy` / `.extraHeader`, `user.signingkey`, `gpg.format=ssh`, `commit.gpgsign=true`, `gpg.ssh.program` equal to `Config.Helper`; shared: `include.path=<vault>.gitconfig`) and agree on every key and value. Without git the strict reader alone decides.
- Git's "Use on this Mac" (`macHookup` op `on`), and Kubernetes' too, needs the person's Touch ID through the engine's approver, with a reason naming the vault, the plugin and the tool on this Mac. plugin.wasm asking is not consent. `off` needs none. Each vault has its own switch (`switches.go`: a record with a MAC), the edit of the person's file goes in with the first vault and out with the last, and `follow.go` keeps the app's files behind it in line with which vaults are open and the person's order of them (`vaultorder.go`). The answer says `perVault: true`, which a plugin needs to tell this app from an earlier one. Azure CLI's works the same (`azhookup.go`): a link `<root>/bin/az` to `Config.Helper` and a marked block at the end of `~/.zshrc`; off leaves the file byte for byte as it was. It goes off in a vault when Azure CLI or the vault is removed.
- SSH's switch (`sshhookup.go`) puts one marked `Include` line at the top of `~/.ssh/config` and writes what it includes: a `Match originalhost` block per server the person chose (as `Host`, but capitals make no difference), and the public halves of the keys. That is in `<root>/ssh`, or on Windows in `~/.ssh/credential-vault-…`, because Windows' ssh refuses a config that the app's service account owns. plugin.wasm sends server names, key names and public keys, each checked, and never config text. One config serves every vault that is on. A server two vaults have goes to the open one that comes first in the person's order. It follows the vault's servers while it is on (op `sync`), as its approval says, and goes off with the plugin or the vault. Its record has a MAC, and the app tells the daemon (`macSwitch`), which plugin.wasm may not. A line the person took out by hand counts as switched off. On Windows `Config.AgentPipe` puts a named pipe in front of the vault's agent.
- Kevaso's switch (`kevasohookup.go`) writes kvo's proxied contexts, one per cluster, to `~/.kevaso/config.d/credential-vault-VAULT-kevaso.yaml` and deletes that file again. The person's own config is not touched. It follows the vault's clusters while it is on (op `sync`), as its approval says, and goes off with the plugin or the vault. Its record has a MAC, and the app tells the daemon (`macSwitch`), which plugin.wasm may not.
- Kevaso Admin's switch (`kevasoadminhookup.go`) writes `~/.kevaso/clusters.d/credential-vault-VAULT.yaml`, which sends kvoadm in one cluster's folder to the vault. It is on for one cluster and folder per approval, and only when the folder's CA is the one the vault signed in to. What was approved is in memory only (`kevasoAdminOn`); the record says only that there is a file to remove after a crash, and is never read. It goes off with every lock (`teardown`, beside the other steps, so none that hangs keeps kvoadm's file there), and at the app's start for a vault the app did not get to lock. Without an approval it only shrinks: `hostDaemon` takes a cluster out when it passes on its `signOut`. A daemon that starts is off; while something is on, or the daemon did not take the last off, the engine tells it again every half minute (`reconcile`), and so does a look at the tab.
- "Sign in with Kevaso Admin" (`kevasolink.go`): the host method `kevasoAdmin`, for the official Kevaso plugin only, lists the clusters the official Kevaso Admin of the same vault is signed in to (op `get`, with a random end for the user name to propose), and signs in to one with an invite made there (op `signIn`). The engine checks the names and the role, writes the one approval itself, looks again at the vault, the plugins and the cluster's CA after it, and only then tells Kevaso Admin's daemon to make the invite (`grantInvite`) and Kevaso's to use it (`signInWith`). It refuses a cluster Kevaso is signed in to already. The activity gets `kevaso.link.started`, and at Kevaso's `signInDone` `kevaso.link.done` or `.failed`; a failed one gives the address back. The code goes from daemon to daemon through the supervisor's integration call. plugin.wasm of either may not call these methods of its daemon, nor a `cv/…` one.
- Kevaso Admin's sign-in (`kevasossh.go`): the host method `kevasoSSH`, for the official Kevaso Admin plugin only, lists the official SSH plugin's keys by name and fingerprint (op `get`), and signs in over SSH (op `signIn`). It takes only what the person has just typed in the form: the event is in the call's context, so plugin.wasm cannot make the app connect anywhere by itself. The engine looks up the server's key, compares it with those it can know, writes the approval, looks again at the vault, both plugins and the key after it, and only then grants the login (`grantLogin`), opens the way (`egress.Passage`) and tells the daemon (`signInOverSSH`). The daemon's `sshAddresses` is answered by the engine and not by plugin.wasm: any address other than the approved one needs a second approval. When the person names no user, it is the one kvoadm has for that address and server key, or root. `AllowAddresses` writes the rules when `signInDone` says that it went well. Everything ends with the vault's lock, or after 9 minutes. A sign-in whose address cannot be kept is ended again (`signInUndone`).
- While plugin.wasm is inside the export host call, shared merge cannot re-enter wasm. The first `Put` writes a placeholder shared file that already passes the filter. The real merge runs afterwards. Git's shared file needs no wasm and is written at once.
- Removing a vault rebuilds shared files with the remaining vault's merge. That merge result is filtered the same way; a refused body is not written.

## Open issues

- The real guest image still has to start the agent, the supervisor, and `ServeProxy`. This package talks vsock; it does not boot Linux.
- A vault name must also be a start-params slug (`[a-z]...`) because plugin `start` uses that grammar.
- `PluginView` on a locked vault returns an error view rather than a Go error.
- Tool fetch uses `resolver.Fetch`, which dials the URL in the lock. Hello has no tools. A plugin with tools needs the fake tool sources' URLs, or Fetch will try the public internet.
- Runtime layers and archive unpack run only when tool sources are the public sites (`Sources` nil or a zero `Resolver`). Tests that point `KubeBase`, `GitHubAPI`, `PyPIBase`, or `AZL3Base` at a fake keep the previous stand-in install path.

## Tools and runtimes

On Install, Update, unlock, and `addTool`, the engine installs the plugin's `runtimes` (and their deps) from the pinned Azure Linux 3 RPMs in `runtimes.json`, then pushes each locked tool with `kind`, `member`, `entry`, and `launcher`. Layers are `certs`, `libc`, `shell`, `python`, and `git`. tzdata is omitted, matching the old app. The engine does not run `check` after install in this round; `core/toolcheck` does.

## Shells

A vault has an Allow shells switch (`SetShells`, off by default, Touch ID to turn on, audited as `vault.shells`). `OpenShell` refuses with `ErrShellsOff` while it is off and for a locked vault. The first shell installs the `shell` and `certs` runtime layers in the vault. A shell is one agent connection carrying `spec/wire` shell frames; `Shell.Write`, `Resize` and `Close` act on it and a `ShellSink` receives output and the exit code. Lock, destroy and turning the switch off close every shell of the vault. `shell.opened` and `shell.closed` are audited; content never is. At most `MaxShells` (8) per vault.
