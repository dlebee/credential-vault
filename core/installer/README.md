# installer

`installer` installs, updates, and removes plugins in a vault.

A plugin is one release: `cvplugin.yaml`, the assets it names, and `SHA256SUMS`. In development the release is a local folder. In a real build it is a GitHub release. Both are checked the same way. This package downloads on the Mac. It does not push files into the vault and it does not import a fakes package.

Tests use `core/fakes/releases`, `core/fakes/toolsrc`, and `core/fakes/biometric` with `-tags fakes`.

```bash
go test -race -count=1 -tags fakes ./core/installer/...
```

## API

```go
ins, err := installer.Open(installer.Config{
    Root:     root, // files land in <root>/plugins/<vault>/<id>/<version>/
    Approver: approver,
    Rules:    rulesStore,
    Logs:     func(vault string) (*audit.Log, error) { return logs[vault], nil },
    Arch:     "arm64",
    Sources:  &toolsrc.Resolver{KubeBase: kube.URL},
    Releases: github, // used later by Update
})

plan, err := ins.Plan(ctx, installer.Source{
    Repo:   releases.Repo{Owner: "acme", Name: "cv-hello"},
    Client: github, // or Folder: &releases.LocalFolder{Dir: dir}
    // Tag empty means the newest release.
}, "prod", nil)

err = ins.Apply(ctx, plan, installer.Choices{}, "Add Hello 0.1.0 to vault prod.")

up, err := ins.Update(ctx, "prod", "hello")
if up.NeedsApproval {
    err = ins.Apply(ctx, up.Plan, installer.Choices{}, reason)
}
err = ins.Remove(ctx, "prod", "hello", "Remove Hello from vault prod.")
locked, err := ins.LockOptional(ctx, "prod", "azure-cli", "kubelogin")
locked, err = ins.AddOptional(ctx, "prod", "azure-cli", "kubelogin")
list, err := ins.Installed("prod")
```

`Plan` fetches the release (`Latest`, or `Get` when `Tag` is set), checks it with `releases.VerifyFiles`, parses and validates `cvplugin.yaml`, calls `CheckTag`, requires the manifest repository and path to equal the source, refuses a plugin id reserved for another repository or already installed from a different one (`ErrPublisher`), requires each manifest asset digest to equal the verified file, resolves required tools, and expands rules and exports. It does not prompt and does not write. `InstallPlan` is what the Add-to-a-vault screen shows: tools with versions and sources, daemons, static hosts, the dynamic flag, optional tools, variables with choices, and export file names. A local folder sets `Developer`.

`Apply` needs Touch ID. `reason` is the sentence the dialog shows. Cancel, timeout, and an unavailable sensor return `ErrNotApproved` and write nothing. The version directory gets the release files, `SHA256SUMS`, and `tools.lock`. The installed set is `<root>/plugins/<vault>/installed.json`. Rules are recorded with `rules.ApplyInstall`. The audit kinds are `plugin.install`, `plugin.update`, and `plugin.remove`.

`ApplyAll` applies several update plans of one vault with one approval. Without it nothing is written; after it each plan is written by itself, and one that fails keeps its installed version.

`Choices.Optional` names optional tools to lock. `Choices.Variables` must equal the values `Plan` expanded. Changing a variable means planning again. An update plan already carries the installed choices; `Apply` of that plan refuses new choices.

`Update` reads the newest release from the source recorded at install. It diffs the installed plugin: new hosts, new tools, dynamic turned on, new daemons, and tools that come from another source. A new channel on an existing daemon and a new export name also count, because both are crossings the install screen shows. A newer build of a tool that was already locked, from the same source, does not. A source is the manifest's `from`, or its `url` with the version left out, and who vouches for the file. The plan carries the whole diff (`InstallPlan.Diff`), and `UpdateDiff.Also` words what is not an address or a tool, in counts, for the approval. If nothing new is asked and `QuietUpdates` is set, `Update` writes the release and returns `Applied`. Otherwise it returns the plan with `NeedsApproval`, and the caller calls `Apply`. Cancelling that prompt leaves the installed version in place. A release that is not newer and changes nothing returns `ErrCurrent`. An older release returns `ErrOlder`.

`Remove` needs Touch ID, removes the plugin directory, calls `rules.RemovePlugin`, and audits. A plugin that is not installed returns `ErrNotInstalled` and does not prompt.

`LockOptional` resolves one optional tool and returns the lock entry without writing. `AddOptional` locks that tool and records it. The caller has already asked Touch ID. Neither method prompts or pushes the tool into the vault. A caller that pushes the tool should resolve with `LockOptional`, push, and record with `AddOptional` only after the push succeeds.

`Logs` must return the same `*audit.Log` the rules store uses for that vault.

## Decisions

- The plan holds the bytes that were verified. `Apply` writes those bytes and does not download the release again, so a tag that moves between the screen and Touch ID cannot change what is installed. Required tools are resolved again at `Apply` when an optional tool is included. If a required tool's lock no longer matches the plan, `Apply` returns an error and the caller plans again.
- Optional tools stay out of the plan's lock. The screen lists them apart. They are locked only when `Choices.Optional` asks for them. An update re-resolves the optional tools that were installed, and does not add a new optional tool by itself.
- A GitHub release that is not marked immutable is refused (`ErrMutable`). A development folder is not checked for that flag. The plan's `Developer` field is how the screen shows that the source is a folder.
- The sample placeholder digest `sha256:…` is refused. `releases.VerifyFiles` already refuses it inside `cvplugin.yaml` and inside `SHA256SUMS`. The installer also refuses it on each manifest asset, and refuses a manifest digest that does not match the file.
- Each daemon must ship `<daemon>-linux-<arch>` for the vault's CPU. A release that only ships the other CPU is refused.
- `rules` has no call that replaces a stored manifest. An update removes the plugin's rules and installs the new manifest. Asked rules survive that removal, so a host the plugin already asked for is not asked again. If the new install fails, the previous manifest is installed again.
- An update that asks for nothing new still needs Touch ID unless `QuietUpdates` is set. The zero value prompts. A new host, tool, daemon, channel, or export, a tool from another source, or dynamic rules turning on, always prompts, even when quiet updates are on.
- The same plugin version can still be an update. A development folder may gain a host without changing the version, and a tool range may resolve to a newer file. `ErrCurrent` is returned only when the version is the same and the diff, the lock, and the crossings are unchanged.
- Touch ID is not held under the installer lock. A callback may call `Installed` or `Plan`. It must not call `Apply`, `Update`, or `Remove`.
- Files are mode `0600` and directories are mode `0700`. The index and the version directory are replaced by a temporary sibling and a rename.
- The rules store and this package share one audit log per vault. Two logs on one directory are not safe.
- Plugin ids are tied to a publisher. The first successful install of an id records that manifest repository in `<root>/plugins/publishers.json`. A later plan of the same id from another repository is refused, and the error names both repositories. Removing the plugin does not forget the pin.
- The catalog ids `kubernetes`, `azure-cli`, `github-cli`, `git`, `digitalocean`, `linode`, `wrangler`, `ssh`, `kevaso`, and `kevaso-admin` are reserved for `github.com/dlebee/credential-vault` even before the first install. A development folder still works for those ids when the manifest repository matches.
- `InstallPlan.Exports` lists every export file for this vault so the install screen can say the plugin writes files the user may feed to other tools.

## Open issues

- A crash between writing the index, the rules file, and the audit line can leave those three out of step. The next `Open` does not repair that. `Installed` reports a record whose files are missing.
- `ExpandStaticRules` cannot fill `{{vault}}`. A plugin whose static rule uses `{{vault}}` fails at `Plan`.
- An update that adds a variable used by a rule fails until that variable has a value. `Update` reuses the values recorded at install and does not ask for new ones.
- A tool range is resolved again on `Update`. Pressing Update on the same plugin version moves the lock when a newer file is in range. There is no separate "refresh tools" call.
- Release signatures and GitHub artifact attestations are not checked. `SHA256SUMS` shows the bytes match the published list.
- Private repositories need a token. The releases client sends none.
- Two processes must not share a root. There is no file lock.
- A failed update that also fails to put the previous rules back returns both errors. The vault may then have the plugin files and no rules record until the caller removes or reinstalls it.
- JSON duplicate keys in `installed.json` are not rejected. `encoding/json` keeps the last one.
- The installer does not fetch tool files. The lock is what a later step downloads, checks, and pushes into the vault.
