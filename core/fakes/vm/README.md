# vm fake

In-process vault VM for tests. It implements `core/ports/vm`. Every file that defines the fake is built only with `-tags fakes`. A release build does not pass that tag, so this package is not in the binary. `scripts/check-nofakes.sh` builds a sample without the tag and checks that with `go tool nm`.

```bash
go test -race -count=1 -tags fakes ./core/ports/vm/... ./core/fakes/vm/...
```

Import it as `github.com/dlebee/credential-vault/core/fakes/vm`. The package name is `vm`, same as the port; alias one of them at the call site.

The guest is a function in this process. Host `Dial` and guest `ListenVsock` meet on an in-memory listener, and each accepted connection is a `net.Pipe`. Guest `DialHost` and host `Listen` are the same arrangement in the other direction. Nothing opens a vsock device, a socket file, or the disk image.

## API

```go
h := vm.New()
h.SetGuest(func(g vm.GuestEnv) {
    ln, _ := g.ListenVsock(7)   // host Machine.Dial connects here
    c, _ := g.DialHost(3128)    // host Machine.Listen accepts this
    _ = g.DiskKey()             // key read from the boot connection
    <-g.Stopping()              // Stop asked the guest to exit
})
h.FailStart(errors.New("no disk"))   // next Start fails, one shot
h.SetGrace(0)                         // Stop forces as soon as it has asked
h.SetTimer(func(d time.Duration) <-chan time.Time {
    ch := make(chan time.Time)
    close(ch) // fire immediately; tests do not wait StopGrace
    return ch
})

got, _ := h.Create(ctx, spec) // spec.DiskKey must be non-empty
m := got.(*vm.Machine)
m.Start(ctx)                  // delivers the key as JSON unlock on 1031, then Running
m.DiskKey()                   // copy of the bytes the guest side read
m.Crash()                     // Done closes, connections return ErrReset
m.Stop(ctx)                   // graceful, then connections closed
```

`Create` returns a `port.Machine`. `DiskKey`, `Spec`, and `Crash` are on the concrete `*Machine`.

`GuestEnv.DiskKey` is nil until the boot read succeeds. `(*Machine).DiskKey` is the same bytes. `(*Machine).Spec` is the spec from `Create`, including before `Start`. Both return copies.

`SetOnStart` runs on the `Start` caller once the state is `Starting` and before the key is sent. `Dial` there returns `ErrNotRunning`. The hook may `Listen`. It must return. `Stop` from the hook cancels the boot and `Start` returns `ErrDone`.

With no guest function, `Start` still delivers the key and then waits to be asked to exit.

## What a test can make it do

| Control | Effect |
| --- | --- |
| `SetGuest` | The function runs inside the machine after the key is delivered. |
| `FailStart` | The next `Start` on any machine of this hypervisor returns the error. The guest does not run and the key is not sent. `Done` stays open. |
| `(*Machine).Crash` | Only while `Running` or `Stopping`. `Done` closes. Later reads and writes return `ErrReset`. |
| `SetGrace` / `SetTimer` | How long `Stop` waits after it has asked the guest to exit. The default wait is `port.StopGrace`. |
| Empty `DiskKey` | `Create` returns `ErrEmptyDiskKey`. |

`Dial` before `Running` returns `ErrNotRunning`. After the machine has finished it returns `ErrDone`. `Stop` closes every connection it still holds. A second `Stop` waits for the first and returns nil.

## Decisions

- The boot key is not stored by assigning the spec slice into the guest. `Start` writes `{"op":"unlock","key":"<standard base64>"}` on one end of a `net.Pipe` and reads it back on the other, on guest port 1031 (the agent port), then checks the bytes match. The guest side answers `ok`. `DiskKey` returns what that read produced. The host's copy of the key is wiped after the write. After boot the listener is closed so a test guest can listen on 1031.
- `Dial` does not wait and does not retry. The previous VM polled until the guest listened. Tests here listen, signal, then dial. A missing listener is `ErrRefused` at once.
- `Stop` sets the state to `Stopping` and closes `GuestEnv.Stopping` before it closes connections, so the guest can still write on an open pipe. The graceful test writes `bye` in that window. When the guest returns, or the grace timer or `ctx` fires, or the machine crashes, every connection and listener is closed.
- The grace timer is injectable. Tests that force power off close the timer channel instead of waiting 3 seconds. The default timer is stopped if the guest exits first.
- A crash marks connections before it closes the pipes, so a blocked `Read` wakes and returns `ErrReset` rather than a clean EOF. `Stop` does not mark them.
- `FailStart` is one shot and is shared by every machine on the hypervisor. A cancelled `Start` does not consume it. A failed boot leaves `Done` open; `Start` can be called again. A machine that reached `Running` cannot.
- Listener backlog is 32. A further `Dial` returns `ErrRefused`. The two directions do not share port numbers: guest port 3128 and host port 3128 are different listeners.
- `net.Pipe` has no buffer. A `Write` blocks until the peer `Read` takes the bytes. Callers must not write and read the same connection from one goroutine with nobody on the other end.
- The fake does not open `DiskPath` and does not reserve `MemoryMB` or `CPUs`. It records them on `Spec` so a test can see what `Create` was given.

## Open issues

- `Stop` cannot preempt a guest that ignores `Stopping` and never touches a connection. The call returns when the timer fires, and the goroutine stays until it unblocks. A guest must not panic.
- The delivered key stays in the process so tests can read it. The real guest wipes the key after it loads the disk.
- `SetTimer` is invoked even when the guest is about to exit, so a test can see the grace duration. The channel it returns is not stopped.
- `SetOnStart` runs on the `Start` goroutine. A hook that blocks on the guest deadlocks the boot.
- Id collisions are not a concern; there is no address allocator beyond the port number the caller picks. Port 0 is allowed.
- The check script needs `go` and `go tool nm`, and the sample is built with default flags so the port's symbols stay in the binary.
