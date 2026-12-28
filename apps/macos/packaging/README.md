# macOS packaging

Assembles `Credential Vault.app` into `out/`. The `app` target builds,
copies, ad hoc signs, and checks the binaries. It never launches the app.

## Build

```bash
make -C apps/macos/packaging app
```

That target:

1. `make ui` at the repository root. That target is a no-op while a
   directory named `ui/` exists, so packaging then runs `npm ci` and
   `npm run build` in `ui/` when `ui/dist/index.html` is missing.
2. `make -C apps/macos/images` when that directory exists; otherwise it
   prints a note and continues.
3. `make -C apps/macos/native` so the Swift static libraries exist.
4. Builds `./apps/macos/app` and `./cmd/cv` for this Mac, or for the
   one `ARCH=arm64` (Apple silicon) or `ARCH=amd64` (Intel) names.
   The app is linked with `-X main.passkeyRP=$(PASSKEY_RP)` (default
   `dlebee.github.io`) so the iPhone passkey method is in the Mac build.
   The app is linked with the SHA-256 of the kernel and initramfs it is
   bundled with (`image-pins.sh`, `apps/bootsum`) and boots no others.
   It is also linked with one SHA-256 over every file of `ui/dist`
   (`page-pin.sh`): at start it reads its pages once, checks them and
   serves only what it checked.
5. Assembles `out/Credential Vault.app`:
   - `Contents/MacOS/CredentialVault` — the app
   - `Contents/MacOS/cv` — the helper the Claude Desktop extension runs
   - `Contents/Resources/ui` — `ui/dist`
   - `Contents/Resources/images` — kernel and initramfs when present
   - `Contents/Resources/AppIcon.icns` — copied from `src/macos/app/icon`
   - `Info.plist` with bundle id `io.github.dlebee.credential-vault.m6`
     (distinct from the old app's `io.github.dlebee.credential-vault`)
6. Ad hoc `codesign`: `cv` with no entitlements; `CredentialVault` and
   the bundle with `entitlements.plist`.
7. `check-nofakes.sh` on both binaries: no `core/fakes` packages, no
   `core/bridge/wstest`, no `/__test/` strings.
8. `check-imagepins.sh`: the app binary carries the digests of the
   kernel and initramfs in `Contents/Resources/images`. Without them the
   app would refuse to start a vault.
9. `check-pagepin.sh`: the app binary carries the digest of
   `Contents/Resources/ui`. Without it the app would refuse to start.
10. `check-entitlements.sh`: `codesign -d --entitlements -` on each
   binary and the bundle. Fails if `keychain-access-groups` is present.
   This check does not run the binaries.

`LSUIElement` is not set. The old app had a dock icon; this bundle keeps
one, plus the menu bar item.

## Entitlements

Ad hoc (`entitlements.plist`), used by `make app`:

- `com.apple.security.virtualization` on `CredentialVault` and the
  bundle — Virtualization.framework
- `cv` is signed with no entitlements. It talks to the running app over
  the unix socket. It does not run VMs and does not open the sealer.

`keychain-access-groups` is omitted from the ad hoc build. With an ad
hoc signature and no provisioning profile, macOS kills a process that
carries that entitlement at launch.

Release (`entitlements.release.plist`), used only by the documented
Developer ID commands:

- `com.apple.security.virtualization` — vault VMs
- `com.apple.security.cs.allow-unsigned-executable-memory` — compiled plugins

Passkey release (`entitlements.passkey.plist`), used only when a Developer
ID provisioning profile is embedded as `Contents/embedded.provisionprofile`:

- the release entitlements above
- `com.apple.application-identifier` and `com.apple.developer.team-identifier`
- `com.apple.developer.associated-domains` = `webcredentials:dlebee.github.io`

Do not put the associated-domains entitlements on an ad hoc build: without
the profile, macOS kills the process at launch. Without the profile, the
Mac build still contains the passkey method and reports it unavailable.

The helper stays without entitlements.

No network-server entitlement. The UI has no listening port.
No `keychain-access-groups`: the sealer stores a CryptoKit
`dataRepresentation` blob in a 0600 file under the app root, the same
approach as `src/macos/enclave`. See `apps/macos/native/sealer/README.md`.

## Release (commands only, not run)

```bash
make -C apps/macos/packaging release
```

That target prints Developer ID `codesign` lines (hardened runtime,
timestamp), `notarytool submit`, and `stapler staple`. The app is
signed with `entitlements.release.plist`. The helper is signed with no
entitlements. The target does not sign with a Developer ID and does
not contact Apple.

## Decisions

- Bundle id is new so this rewrite can sit next to the installed old app.
- The helper lives in `Contents/MacOS/cv`, matching the rewrite contract.
  The old app put the helper in `Contents/Helpers/credential-vault.app`.
- Icon files are copied from `src/`; `src/` is not modified.
- The no-fakes check follows `core/bridge/wstest/scripts/check-nofakes.sh`
  and the fakes packages' scripts, applied to the already-built binaries.
- The entitlements check reads `codesign` output only.

## Open issues

- Image layout depends on `apps/macos/images`. `make app` builds images
  when that directory is present.
- Ad hoc launch and vault create work: the sealer needs no keychain
  access group.
