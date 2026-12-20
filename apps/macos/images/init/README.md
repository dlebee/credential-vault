# init

Linux `/init` for a vault VM. Built by `../build.sh` as a static binary
and packed into the initramfs.

It loads the disk and vsock modules, starts `guest/agent` on vsock 1031
with `guest/supervisor` (`agent.ListenVsock`), and unlocks `/dev/vda`
through `agent.LUKS` when the host sends the unlock op. After unlock it
copies `/init` to `/run/cv/cvexec` for plugin launchers. `PATH` includes
`/root/.cv/tools`. Vsock 1032 powers the guest off for the vmtest. See
`../README.md`.

```
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /tmp/cv-init ./apps/macos/images/init
```

This package is not started on the Mac. There is no unit test here: the
headless boot is `make -C apps/macos/vz vmtest`.
