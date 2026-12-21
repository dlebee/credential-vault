# Throwaway login box image

The image the login box (apps/macos/loginbox) boots: the vault kernel, an
initramfs that mounts the disk read-only under a RAM overlay, and an ext4
disk with Chromium in the cage kiosk compositor. Nothing the box writes
survives it.

- `packages.lock` pins every Alpine package by SHA-256. `resolve.py`
  regenerates it (review the diff before committing).
- `guest/login-init` is the box's PID 1: network (NAT), the sign-in bar
  extension (`guest/cvbanner`), the display at the Mac's scale, Chromium.
  The URL and the code arrive on the kernel command line and are filtered
  to plain URL characters and letters, digits and dashes.
- `guest/loginbox` (Go, repo root) is cvsend: the bar's Cancel reaches
  the Mac on vsock 7001 through it. In token mode (`cvmode=token`) the bar
  shows a token field; cvsend seals the token to the vault agent's
  one-use key (`cvkey`, spec/sealbox) and sends only the sealed message.

Build (needs apps/macos/images built first, mke2fs with -d, Go):

    make -C apps/macos/images/loginbox
    make -C apps/macos/images/loginbox install ROOT=<app data root>

A dev build uses the image installed this way. A release build gets it on
first use (core/boximage): the "Open in a throwaway browser" button
downloads release `loginbox/v<VERSION>` from the official repository (its
id pinned, the release immutable), shows the progress, checks every asset
against `SHA256SUMS` and the joined, decompressed files against
`loginbox.SHA256SUMS`, installs them into `<root>/loginbox` in one swap,
and then opens the box. A failed download installs nothing and can be
retried. The app names the image version it uses (`VERSION` here equals
`core/boximage.Version`, checked by a test), so an app update can move to
a new image.

## Reproducible build and release

- `build.sh` gives the same bytes for the same `packages.lock` on one
  host: one time for every file (`SOURCE_DATE_EPOCH` for mke2fs, which
  needs e2fsprogs 1.47.1 or newer), a fixed filesystem UUID and hash seed,
  and an initramfs written by `mkinitramfs` (sorted, root-owned, numbered
  inodes, no gzip time). Checked on a Mac: two builds, identical
  `SHA256SUMS`. A Mac build and the release runner's are not compared.
- `package.sh <dest>` makes the release assets: `Image`, `initramfs.gz`,
  `loginbox.SHA256SUMS`, the disk as `disk.img.zst.00`, `.01`, … (zstd
  -19, 200 MiB parts, under the 256 MiB asset cap) and `SHA256SUMS` over
  them. About 340 MB to download, 1.1 GB installed.
- `.github/workflows/release-loginbox.yml` runs on a `loginbox/v*` tag
  (macOS runner, Homebrew e2fsprogs): it builds twice and fails unless the
  bytes match, packages twice and compares, checks the package with the
  app's own fetcher, then publishes.

## Release blockers

- Chromium runs as root with `--no-sandbox`. The box is a throwaway VM
  with nothing of a vault in it, but a browser exploit there runs as root
  in that VM. Running Chromium as an unprivileged user with its sandbox is
  still to do.
- Size: 1.1 GB on disk (340 MB to download). Acceptable for a one-time
  download, but worth trimming (fonts, locales) before it ships.
