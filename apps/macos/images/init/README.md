# init

Linux `/init` for a vault VM. Built by `../build.sh` as a static binary
and packed into the initramfs.

It loads the disk and vsock modules, starts `guest/agent` on vsock 1031
with `guest/supervisor` (`agent.ListenVsock`), and unlocks `/dev/vda`
through `agent.LUKS` when the host sends the unlock op. After unlock it
copies `/init` to `/run/cv/cvexec` for plugin launchers. Init's own `PATH`
holds the initramfs's folders only and its helpers (`cryptsetup`, `mke2fs`,
`mount`) are started by full path; the daemons get `/root/.cv/tools` first.
Vsock 1032 powers the guest off for the vmtest. See `../README.md`.

The disk's LUKS2 header is not trusted as found (`luksheader.go`): it is
read once, both copies are judged, and only the metadata a vault's own
format writes passes (one `luks2` keyslot stored with `aes-xts-plain64`,
one `aes-xts-plain64` segment, no tokens, flags or requirements).
`cryptsetup` opens the disk from a copy of those checked bytes
(`--header`), and after every open the kernel's device-mapper table must
say `aes-xts-plain64` over `/dev/vda` (`dmtable.go`) before anything is
formatted or mounted. A disk is formatted only when the host's unlock op
says the vault is new (`"new":true`); otherwise a disk with no header, a
refused header or no filesystem fails the unlock with the reason.

```
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o /tmp/cv-init ./apps/macos/images/init
```

This package is not started on the Mac. There is no unit test here: the
headless boot is `make -C apps/macos/vz vmtest`.
