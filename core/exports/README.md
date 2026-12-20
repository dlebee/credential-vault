# exports

Files a plugin places on the Mac for other programs. The app's directory is `~/.cv/exports`. This package takes the root as an argument so tests can use a temporary directory.

A file is stored at `<root>/<plugin id>/<name>`. `name` is an export from the plugin manifest after `manifest.ExpandExports` fills `{{vault}}`, `{{plugin}}`, and that vault's variables. Anything else is refused. The store does not follow or create symbolic links. A symlink at any component of the path, including the plugin directory and the file itself, is an error and is left in place.

There are two kinds of export:

- A template that contains `{{vault}}` is per-vault. The plugin writes it with the export host call, through `Store.Put`.
- A template that does not contain `{{vault}}` is shared. The plugin cannot write it. When a per-vault file changes and the manifest declares a shared export, the store calls a `Merger` and writes what it returns.

Locking a vault does not remove or rewrite these files. They name local ports that refuse connections while the vault is locked. This package has no lock method. `RemoveVault` deletes one vault's per-vault files and rebuilds shared files from the vaults that remain. `RemovePlugin` deletes the plugin directory and does not call merge.

Every successful write and removal is appended to that vault's `core/audit` log. The fields are the relative name and the size in bytes. The bytes of the file are not a field and are not written into the log. A refused name is logged as `export.refuse` when that vault has an auditor.

## API

```go
s, err := exports.Open(root)
err = s.SetAuditor("prod", log) // *audit.Log

err = s.Put(m, "prod", "kube/prod.config", body, []exports.Vault{
    {Name: "prod"},
    {Name: "dev"},
}, exports.MergerFunc(func(name string, files map[string][]byte) ([]byte, error) {
    // files maps a vault name to that vault's per-vault export.
    return merged, nil
}))

err = s.RemoveVault(m, exports.Vault{Name: "prod"}, []exports.Vault{{Name: "dev"}}, merge)
err = s.RemovePlugin(m, []exports.Vault{{Name: "prod"}, {Name: "dev"}})
```

`Open` creates `root` at mode `0700` when it is missing. Directories created later are `0700`. Files are `0600`. A write is a temp file in the same directory, fsynced, then renamed over the destination.

`Put` takes every vault that should appear in the shared file, including the one being written. The new body is passed to merge in memory. Other vaults are read from disk. Pass the full list on every call. A vault left out is left out of the shared file.

`Merger.Merge` is called once per expanded shared name. `name` is that path (`kube/config`). `files` has one entry per vault that currently has the per-vault file. Vaults that have not exported yet are omitted. When no vault has a file, merge is not called and the shared file is removed.

`Merge` runs while the store holds its lock for that plugin. It must not call back into the store. The map and the slices are only valid for the call, and map iteration order is not significant.

`MaxFileBytes` is 1 MiB. A larger body, or a larger merge result, is refused and nothing new is written.

Audit kinds are `export.write`, `export.remove`, and `export.refuse`. Write and remove fields are `name` and `size`. A refusal also has `reason`, a short phrase, still without the file body.

## Decisions

- The manifest name is appended under the plugin directory. `exports: [kube/config]` for plugin `kubernetes` is `~/.cv/exports/kubernetes/kube/config`, which matches the kubernetes sample and the spec tree. The git sample lists `git/config`, so the file is `~/.cv/exports/git/git/config`.
- Shared and per-vault are split by whether the template contains the placeholder `{{vault}}`. `{{plugin}}` and other variables do not make a name per-vault.
- Merge takes one body per vault, matching the host call. A manifest with a shared export and more than one per-vault template is refused (`ErrAmbiguous`). A per-vault template that expands to more than one file for a vault is refused (`ErrFanOut`). Several shared templates are allowed: each is merged from that single per-vault file, and `name` tells them apart.
- The vault list is an argument, not remembered state. The process can restart and the next `Put` or `RemoveVault` still finds the files, as long as the caller passes the vaults and their variables.
- Shared writes and the rebuild after `RemoveVault` are audited on the vault that triggered the call. Per-vault removals are audited on that vault. `RemovePlugin` audits a per-vault file to its vault, and a shared file to every vault whose variables expand to that name.
- A path is checked one component at a time with `Lstat`. `MkdirAll` is not used under the root, because it follows intermediate symlinks.
- `RemovePlugin` refuses the whole call when it sees a symlink, before it deletes anything.
- An empty merge input removes the shared file instead of calling merge. Destroying the last vault therefore does not ask the plugin to build a file from nothing.
- `RemoveVault` builds the new shared bytes before it deletes anything. The shared file is replaced before that vault's own file is removed, so a directory is not deleted out from under the shared write. A merge error leaves the vault's files where they are.
- The same bytes are written again on a second `Put`, and merge runs again. Skipping an unchanged file would hide a retry that exists to repair a shared file that failed to update.
- This package writes the bytes it is given. The engine filters Kubernetes kubeconfigs and Git configs before `Put`. Other plugins are stored unchanged.

## Open issues

- The approved git screen shows `~/.cv/exports/git/config` and `~/.cv/exports/git/research.gitconfig`. The git sample manifest's names are `git/config` and `git/{{vault}}.gitconfig`, which this package stores one directory deeper. Kubernetes agrees with its screen. The sample or the screen has to change; this package follows the manifest.
- `spec/protocol` merge params have no export name. `Merger` takes the name so two shared files can differ. The wasm host has to pass that name beside the params object.
- A shared template whose variables differ per vault expands to the union of those names. A name produced by an older value of a variable is not deleted, because the store is not told the old value. `RemovePlugin` deletes it. `Put` does not.
- A crash after the rename and before the audit append leaves a file with no log line. A crash the other way round is not possible: the log line is written after the file.
- There is no cross-process lock. Two processes on the same root can interleave.
- Between `Lstat` and `Chmod` or `Open`, a directory could be replaced with a symlink. The check is per component and refuses a symlink it sees; it does not take a directory file descriptor.
- `Open` refuses a root that is itself a symlink. It does not inspect the parents of root.
- Directory fsync errors `EINVAL` and `EPERM` are ignored, same as the audit log, so a platform that cannot sync a directory still commits the rename.
- A merge error or a failed shared write leaves the per-vault file unchanged, because the per-vault file is written only after merge returns. If the per-vault write succeeds and a later shared write fails, the shared file can be one generation behind. The next `Put` or `RemoveVault` rebuilds it.
- `ErrAmbiguous` manifests cannot `Put` or `RemoveVault`. `RemovePlugin` still deletes the directory.
