# vz

`core/ports/vm.Hypervisor` on Virtualization.framework, through
`github.com/Code-Hex/vz/v3`. Build constraint for the real implementation:
`darwin && cgo`.

```go
h := vz.New(vz.Config{Images: imagesDir})
m, err := h.Create(ctx, spec)
ln, err := m.Listen(vm.EgressPort)
err = m.Start(ctx)
```

`Images` is the directory written by `apps/macos/images` (`Image` and
`initramfs.gz`, or `arm64/` / `amd64/` under that directory).

## What a machine has

- Linux boot loader, kernel and initramfs from `Images`
- virtio block device on `Spec.DiskPath`, created sparse at 4 GiB if missing, and grown sparse to 4 GiB if smaller (the engine leaves an empty file at create)
- virtio vsock: `Dial` to a guest port, `Listen` for connections the guest
  opens to the Mac (egress on 3128)
- no network device
- virtio entropy
- memory and CPUs from the spec
- serial console appended to a bounded `<vault>.console.log`

`Start` boots the VM, waits until the guest agent answers `status` on vsock
1031, then sends `{"op":"unlock","key":"<standard base64>"}` — the disk-unlock
op `guest/agent` expects. The key is not written on the kernel command line.
The machine's copy of the key and the line it was sent in are wiped as soon
as the delivery returns, whether or not the guest took it. `"new":true` is
added from the start that makes the disk until an unlock has finished (a
`disk.img.new` file beside the disk remembers it): only then does the guest
format a disk. The first unlock leaves `disk.img.used` instead: from then on
a missing or empty disk fails the start and is never made again.

A build linked with its images' digests (`apps/bootsum`; `make app` does
it) boots no other kernel or initramfs, and a packaged build (the
`production` tag) with no digests refuses to boot. The two files are copied
(copy-on-write) into a new private folder as read-only files, hashed
through an open descriptor, and looked at again once the guest answers and
before the key is sent (`staged_darwin.go`). A build without digests and
without the tag (`go build`, `go test`, the vmtest) boots `Config.Images`
as it is.

`Stop` calls `RequestStop` and dials guest vsock 1032 so `/init` can
power off, waits `vm.StopGrace` or until the context ends, then forces
power off. `Done` closes after `Stop` or a crash. This guest kernel
does not deliver the ACPI power-button event to PID 1, so the vsock
halt is what makes graceful stop finish before the force timeout.

## Build and test

Unit tests do not boot a VM and do not need the virtualization entitlement:

```
go vet ./apps/macos/vz/...
go test -race -count=1 ./apps/macos/vz/...
```

A real boot is headless and uses the `vmtest` tag. The test binary must be
ad hoc signed with `vm.entitlements` (`com.apple.security.virtualization`):

```
make -C apps/macos/vz vmtest
```

That target builds the images, builds Hello (`make -C plugins/hello`),
compiles the test, signs it, and runs it. It boots a vault, checks agent
status, starts Hello's daemon, dials control and the `api` channel, stops,
then checks crash detection. A second test dials guest vsock 1032 so
`/init` halts the kernel, and checks `watch` reports that through `Done`.
A third test checks graceful `Stop` finishes before `vm.StopGrace`.
Boot time is logged.

The owner's running credential-vault app is not started, stopped, or
signalled.

## Decisions

- The rewrite guest listens on 1031 and unlocks with the JSON op.
  This hypervisor follows the guest and the engine. The fake does too.
- `Listen` may be called before `Start`. The port is queued and bound when
  the Virtualization.framework VM is created, before the guest runs.
- `Dial` while not `Running` returns `vm.ErrNotRunning`. Boot itself dials
  the agent before the state becomes `Running`.
- `Crash` is on `*Machine` for the vmtest, matching the fake.
- Spec has no disk size. Missing disks are created at `Config.DiskBytes`
  (default 4 GiB, the previous app's size).
- Unit tests cover image lookup, the command line, sparse disk creation,
  the console cap, and the lifecycle. They do not call Virtualization.framework.

## Open issues

- `VZVirtioSocketDevice.Connect` can stall when nothing is listening. Each
  dial is bounded by a timeout and reported as `vm.ErrRefused`.
- Guest `RequestStop` is an ACPI power request. This kernel does not
  deliver it to `/init`. `Stop` therefore dials vsock 1032, which
  `/init` treats as a halt. If the guest still does not exit, `Stop`
  forces power off after the grace period. A vmtest checks graceful
  stop finishes before that timeout.
- After boot the serial `/dev/null` handle is closed. Virtualization
  keeps its own duplicate of the descriptor.
- `VirtioSocketConnection` has no `CloseWrite`. Channel splice still works
  with a full close.
- No connection cap. The previous VM capped host-initiated connections
  because the VM process died near 256 file descriptors.
