# gitconfig

Writes the git config files the app exports for the Git plugin. plugin.wasm never writes git config text: it sends data with the `gitConfig` host method, the engine checks it with `Validate`, and `Render` / `RenderShared` write the text. The engine then reads the result back with a strict reader and with `git config --list` before moving it into place (`core/engine/gitexport.go`).

## API

```go
f := gitconfig.File{
    Vault:   "prod",
    GitAddr: "127.0.0.1:41913",       // the app's own channel address
    Local:   localToken,              // [A-Za-z0-9_-]
    Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
    Signing: gitconfig.Signing{Public: pub, Sign: true},
    Helper:  helperPath,              // the app's, absolute and clean, or empty
}
if err := gitconfig.Validate(f); err != nil { ... }
text := gitconfig.Render(f)
shared, err := gitconfig.RenderShared([]string{"dev", "prod"})
```

`Render` writes:

- an `http.<http://addr/>.extraHeader` with the local channel token
- `url.<http://addr/host/>.insteadOf` for each exact host (not `*.domain`)
- when a signing key is in use: `gpg.format=ssh` and `user.signingkey` (quoted)
- when a helper path is also present: `[gpg "ssh"] program = "<helper>"` and `commit.gpgsign=true`

`RenderShared` writes one `[include] path = <vault>.gitconfig` per vault name (`[a-z0-9-]`), sorted.

`Validate` refuses: a vault name outside `[a-z0-9-]{1,32}`, a channel address other than `127.0.0.1:<port>`, a token outside `[A-Za-z0-9_-]{0,128}`, a host pattern that is not a host name or `*.domain`, a URL prefix or host with a control character, a signing key that is not `<ssh key type> <base64> [printable comment]`, a helper that is not a clean absolute path, and more than the row limits. No accepted value can end a line.

## Decisions

- `gpg.ssh.program` is section `gpg`, subsection `ssh`, key `program`. Writing `ssh.program` under `[gpg]` is a different key; git 2.46 rejects that file with `bad config line`.
- The helper path is a bare executable. git execs it and appends ssh-keygen's arguments. A value with extra words is not a command line.
- Helper paths and signing keys are double-quoted, so spaces, `#` and `;` in them are read back unchanged.
- URL prefixes a row does not cover are left out, not refused.

## Open issues

- Wildcard `insteadOf` rules are not written; git has no glob form.
