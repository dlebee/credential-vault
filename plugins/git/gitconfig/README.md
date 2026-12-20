# gitconfig

Writes the per-vault `{{vault}}.gitconfig` the Git plugin exports. `plugin.wasm` and the tests share `Render` so the file git includes is the same text the tests parse.

## API

```go
text := gitconfig.Render(gitconfig.File{
    Vault:   "prod",
    GitAddr: "127.0.0.1:41913",
    Local:   localToken,
    Hosts:   []gitconfig.Host{{Patterns: []string{"github.com"}}},
    Signing: gitconfig.Signing{Public: pub, Sign: true},
    Helper:  helperPath, // absolute, or empty
})
quoted := gitconfig.Quote(helperPath)
```

`Render` writes:

- an `http.<http://addr/>.extraHeader` with the local channel token
- `url.<http://addr/host/>.insteadOf` for each exact host (not `*.domain`)
- when a signing key is in use: `gpg.format=ssh` and `user.signingkey`
- when a helper path is also present: `[gpg "ssh"] program = "<helper>"` and `commit.gpgsign=true`

Without a helper, `commit.gpgsign` is omitted. The file never sets `core.sshCommand` and never writes a vault name for the helper to read.

## Decisions

- `gpg.ssh.program` is section `gpg`, subsection `ssh`, key `program`. Writing `ssh.program` under `[gpg]` is a different key; git 2.46 rejects that file with `bad config line`.
- The helper path is a bare executable. git execs it and appends ssh-keygen's arguments. A value with extra words is not a command line.
- Helper paths with spaces are double-quoted.

## Open issues

- Wildcard `insteadOf` rules are not written; git has no glob form.
