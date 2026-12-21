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

Without an installed image the app shows no box button.

Not yet: Chromium runs as root with --no-sandbox, and the image is about
1.1 GB. Both are on the list before this ships.
