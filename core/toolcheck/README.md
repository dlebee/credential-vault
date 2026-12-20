# toolcheck

Runs a plugin tool's `check` command inside a vault through the guest agent.

```go
out, err := toolcheck.Run(ctx, machine, vault, []string{"gh", "--version"})
```

`Run` dials the guest agent on vsock 1031, sends `{"op":"exec","argv":[...]}`, and reads `{"code","output"}`. Combined output is trimmed to 4 KiB. A non-zero exit is an error. `vault` is accepted for the contract; the machine is already bound to one vault.

The engine does not call `Run` on install in this round. Tests do.

## Decisions

- The check is argv, not a shell line. The guest refuses an empty argv and a name that is not a tool name.
- Output is the guest's combined stdout and stderr, already clipped by the agent.

## Open issues

- `Run` does not re-validate the manifest limits (16 args, 256 bytes). The caller is expected to pass a check that `spec/manifest` already accepted.
- A real-vault run of every official check is `core/toolcheck/vm_test.go` (`-tags vmtest`). That test is opt-in and is not part of `make test`.
