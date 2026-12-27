# Throwaway login box image

The image the login box (apps/macos/loginbox) boots, for arm64 (Apple
silicon) and amd64 (Intel): the kernel (linux-virt 7.3.10, the vault's), an
initramfs that mounts the disk read-only under a RAM overlay, and an ext4
disk with Chromium in the cage kiosk compositor. Nothing the box writes
survives it.

- `packages.in` names the packages; `packages-aarch64.lock` and
  `packages-x86_64.lock` pin them and their dependencies by SHA-256.
  `python3 -I resolve.py` regenerates both locks from Alpine's index
  (review the diff before committing).
- Alpine v3.25 keeps only the newest version of each package, so a lock
  stops resolving against Alpine once one of its packages moves on. The
  release workflow keeps a copy of every locked package in the release
  `loginbox-deps-<hash>` (the first 16 hex digits of the SHA-256 of both
  locks; each file named `<sha256>.apk`), and `build.sh` fetches from it
  first, then from Alpine, checking every file either way. A new lock
  gets its copy on its first release run.
- `guest/login-init` is the box's PID 1: network (NAT), the sign-in bar
  extension (`guest/cvbanner`), the display at the Mac's scale, Chromium.
  The URL and the code arrive on the kernel command line and are filtered
  to plain URL characters and letters, digits and dashes.
  The bar also shows the host of the page it is on, since the browser shows
  no address. A page can cover the bar; the window's title, which the app
  writes, says which host the box was opened at.
- `guest/loginbox` (Go, repo root) is cvsend: the bar's Cancel reaches
  the Mac on vsock 7001 through it. In token mode (`cvmode=token`) the bar
  shows a token field; cvsend seals the token to the vault agent's
  one-use key (`cvkey`, spec/sealbox) and sends only the sealed message.

Build (needs mke2fs 1.47.1+ with -d, zstd for packaging, Go):

    make -C apps/macos/images/loginbox                # this Mac's arch, into out/<arch>/
    make -C apps/macos/images/loginbox ARCH=amd64     # or ARCH=arm64
    make -C apps/macos/images/loginbox install ROOT=<app data root>

A dev build uses the image installed this way. Without one, and always in a
release build, the app gets the published image on first use (core/boximage):
the "Open in a throwaway browser" button downloads release `loginbox/v<VERSION>` (Intel Macs:
`loginbox-amd64/v<VERSION>`) from the official
repository (its id pinned, the release immutable), shows the progress,
checks every asset against `SHA256SUMS` and the joined, decompressed files
against `loginbox.SHA256SUMS`, installs them into `<root>/loginbox` in one swap,
and then opens the box. A failed download installs nothing and can be
retried. The app names the image version it uses (`VERSION` here equals
`core/boximage.Version`, checked by a test), so an app update can move to
a new image: the installed folder records its version in a `VERSION` file, an
image of another version (or with no `VERSION`) counts as not installed, and
the old one is deleted once the new one is in place.

## Reproducible build and release

- `ARCH=arm64|amd64 build.sh` gives the same bytes for the same lock on one
  host: one time for every file (`SOURCE_DATE_EPOCH` for mke2fs, which
  needs e2fsprogs 1.47.1 or newer), a fixed filesystem UUID and hash seed,
  and an initramfs written by `mkinitramfs` (sorted, root-owned, numbered
  inodes, no gzip time). Checked on a Mac: two builds, identical
  `SHA256SUMS`. A Mac build and the release runner's are not compared
  (file owners and the disk size differ by host).
- `ARCH=arm64|amd64 package.sh <dest>` makes that architecture's release
  assets: `Image`, `initramfs.gz`, `loginbox.SHA256SUMS`, the disk as
  `disk.img.zst.00`, `.01`, … (zstd -19, 200 MiB parts, under the 256 MiB
  asset cap) and `SHA256SUMS` over them. arm64 is release
  `loginbox/v<VERSION>`; amd64, the same layout, is
  `loginbox-amd64/v<VERSION>` (what the app fetches on an Intel Mac). About 340 MB to download, 1.1 GB
  installed.
- `.github/workflows/release-loginbox.yml` runs on a `loginbox/v*` tag, on
  Linux runners (e2fsprogs built from a pinned source release). It mirrors
  the locked packages if needed, then runs one job per architecture side by
  side: each builds twice and fails unless the bytes match, packages once
  and checks the package with the app's own fetcher. When both pass, it
  publishes both releases. A tag like `loginbox/v0.1.0-rc.1` does the same
  as prereleases no app asks for, to test the workflow.

## Release blockers

- Chromium runs as root with `--no-sandbox`. The box is a throwaway VM
  with nothing of a vault in it, but a browser exploit there runs as root
  in that VM. Running Chromium as an unprivileged user with its sandbox is
  still to do.
- Size: 1.1 GB on disk (340 MB to download). Acceptable for a one-time
  download, but worth trimming (fonts, locales) before it ships.
