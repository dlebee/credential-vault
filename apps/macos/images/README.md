# images

Kernel and initramfs every vault boots from. There is no base disk image
(lab e16): a vault is these two files plus its LUKS2 data disk.

```
make -C apps/macos/images
```

Output is `out/` (gitignored):

| Path | What |
| --- | --- |
| `out/arm64/Image` | Alpine linux-virt 7.3.10, EFI zboot unpacked to a raw arm64 Image |
| `out/arm64/initramfs.gz` | `/init`, kernel modules, cryptsetup, mke2fs, busybox |
| `out/amd64/vmlinuz` | the same kernel for x86_64 |
| `out/amd64/initramfs.gz` | the same initramfs for amd64 |
| `out/Image`, `out/initramfs.gz` | copies of the host architecture |

Downloads are pinned by SHA-256 and cached in `cache/` (gitignored). The
script fetches only the URLs written in `build.sh`.

## Guest `/init`

`guest/agent` and `guest/supervisor` are libraries, so `go build ./guest/...`
does not produce a bootable `/init`. This directory builds
`apps/macos/images/init` for linux, which:

1. Mounts `/dev`, `/proc`, `/sys`, loads vsock, virtio-blk, dm-crypt, ext4
2. Starts the rewrite agent on vsock 1031 (`agent.ListenVsock`) and the
   supervisor under `/run/cv`. A halt listener on vsock 1032 powers the
   guest off. `Stop` dials it so the guest can exit before the force
   timeout; the vmtest also dials it to kill the guest from inside.
3. On `{"op":"unlock","key":"<base64>"}` formats a fresh disk as LUKS2 if
   needed, then calls `agent.LUKS` to open and mount it at `/root`
4. Creates `/root/.cv/tools`, `daemons`, `runtimes`, and `data`
5. Copies `/init` to `/run/cv/cvexec` so plugin launchers can use `#!/run/cv/cvexec`. A hard link cannot cross from the initramfs onto the `/run` tmpfs.

The disk key never appears on the kernel command line. The vault name is
passed as `cv.vault=<name>`.

A second unlock of an already mounted disk returns success so the engine
can send the same key after `Machine.Start`.

## Decisions

- Same Alpine 3.25 / linux-virt 7.3.10 pins as `scripts/build-images.sh` for
  the arm64 kernel and the overlapping packages.
- LUKS2 uses `cryptsetup` because that is what `guest/agent` runs. The
  previous guest used raw dm-crypt ioctls.
- Fresh-disk format uses pbkdf2 so first boot stays short. The disk key is
  already 32 random bytes.
- amd64 is built with the same script. This Mac is arm64; the amd64 files
  are produced but not booted here.

## Open issues

- The guest clock is not set at unlock. Virtualization.framework usually
  exposes an RTC; TLS in a later plugin may still want an explicit time.
- `cryptsetup` and its libraries make the initramfs larger than the old
  mke2fs-only image.
- Runtime layers are assembled by `guest/agent` from RPMs the Mac pushes
  after unlock. The base image still has no Python, git, or CA bundle of
  its own; those come from the layers.
