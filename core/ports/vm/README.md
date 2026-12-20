# vm

Port for one vault's virtual machine. On macOS the implementation is Virtualization.framework. Tests use `core/fakes/vm`.

The machine has no network device. The host dials vsock ports inside the guest. The guest dials ports the host is listening on. The disk key crosses that link once, at boot, which is what lab e03 proved. The rewrite guest listens on vsock 1031 (`guest/agent.DefaultVsockPort`) and unlocks with `{"op":"unlock","key":"<standard base64>"}`. The real hypervisor (`apps/macos/vz`) and the fake both deliver the key that way. Egress stays on host port 3128, matching the previous app.

## API

```go
type Hypervisor interface {
    Create(ctx context.Context, spec Spec) (Machine, error)
}

type Machine interface {
    Start(ctx context.Context) error
    Stop(ctx context.Context) error
    State() State
    Dial(ctx context.Context, port uint32) (net.Conn, error)
    Listen(port uint32) (net.Listener, error)
    Done() <-chan struct{}
}
```

`Spec` is `{Vault, MemoryMB, CPUs, DiskPath, DiskKey}`. `Validate` accepts it when the vault name and disk path are non-empty, memory and CPU count are at least 1, and the disk key is 1 to `MaxDiskKey` (4096) bytes.

`State` is `Stopped`, `Starting`, `Running`, or `Stopping`. The zero value is unset.

| Call | Contract |
| --- | --- |
| `Create` | Checks the spec and returns a Stopped machine. It does not boot. An empty disk key is `ErrEmptyDiskKey`. |
| `Start` | Boots the guest and delivers `DiskKey` as the JSON unlock op on vsock 1031. On success the state is `Running`. |
| `Stop` | Asks the guest to exit, waits up to `StopGrace` (3s) or until `ctx` ends, then closes every connection. |
| `Dial` | Host to guest. Fails with `ErrNotRunning` unless the state is `Running`, and `ErrRefused` when nothing is listening. |
| `Listen` | Guest to host. The egress proxy uses `EgressPort` (3128). Allowed before `Start`. |
| `Done` | Closed after `Stop` or a crash. Left open when `Start` fails before `Running`, so the same machine can be started again. |

The guest answers the unlock line with `ok`. A later `{"op":"status"}` on the same port reports `"unlocked": true`.

A crashed machine's connections return `ErrReset`. `Stop` closes them instead, and reads then see a normal close.

`KeyPort` (1023) and the `key <hex>` helpers (`WriteDiskKey`, `ReadDiskKey`, and the ack pair) remain in this package from the M1 contract. The rewrite guest does not listen on 1023. Implementations deliver the key on 1031.

## Decisions

- The disk key is a boot message, not a field the guest reads from the spec. Lab e03 and the previous guest both took it from a vsock connection, then the guest wiped its copy. `Create` copies the slice so the caller can wipe theirs.
- The rewrite frame is the agent unlock op: one JSON line, standard base64 key, `ok` reply. The previous app used `key <hex>` on 1023. This README follows the guest.
- Key length is not fixed at 32. The previous app required 32 bytes. Lab e03 used 64 for AES-XTS. `MaxDiskKey` is only so the boot line cannot grow without a newline.
- Memory and CPU must be at least 1. The previous platform treated 0 as 1024 MiB and 2 CPUs. Callers pass the real size; this port does not fill in defaults.
- `Dial` fails until `Running`, including during `Starting`, so a caller cannot race the boot key. `Listen` is allowed earlier so the egress proxy is up when the guest dials.
- `ErrReset` lives here even though the interface has no crash method. A real hypervisor learns about a dead VM from Virtualization.framework. Callers that only hold a `net.Conn` can still tell a crash from a stop.

## Open issues

- The guest still needs a clock. The previous key message was how it got one. Nothing in this port supplies the time.
- There is no "fresh disk" bit. The previous host told the guest to format only when it had just created the image. The rewrite guest formats a blank disk on first unlock.
- Service ports other than the agent and egress (shell, exec, git, admin) belong to the guest agent, not this port.
- No cap on how many connections a machine may hold. The previous VM capped host-initiated connections because the VM process died near 256 file descriptors.
- `Vault` and `DiskPath` are only checked for empty. A path that does not exist, or a name the UI cannot show, is the caller's problem. `Validate` does not open the disk.
- The Go constants in this package still name `KeyPort` 1023. Changing them is outside this cleanup; the README and the fake follow the guest.
