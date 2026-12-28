# passkey

The native side of the iPhone passkey unlock method: a platform passkey with
the WebAuthn PRF extension, through `ASAuthorizationController` (macOS 15+).
The core method is `core/vaults/passkey.go`; this package is only the
provider behind `core/ports/passkey`.

    make -C apps/macos/native passkey
    go test -race -count=1 ./apps/macos/native/passkey/

## What it needs to work

The Mac build links the method in and sets the relying party to
`dlebee.github.io` (`PASSKEY_RP` in `apps/macos/packaging/Makefile`).
A build without the signing pieces below reports the method as unavailable.

1. A relying party domain, set at link time: `-ldflags "-X main.passkeyRP=<domain>"`
   on `apps/macos/app`. Empty keeps registration off.
2. `https://<domain>/.well-known/apple-app-site-association` listing this
   app's team id and bundle id under `webcredentials`. The production app
   is `BJNLYJTA8W.io.github.dlebee.credential-vault.m6`.
3. A Developer ID provisioning profile for the app id with the Associated
   Domains capability, embedded as `Contents/embedded.provisionprofile`.
   The release workflow reads it from the `MACOS_PROVISION_PROFILE_BASE64`
   secret when that secret is set.
4. The entitlements `com.apple.application-identifier`,
   `com.apple.developer.team-identifier` and
   `com.apple.developer.associated-domains = webcredentials:<domain>`
   (`apps/macos/packaging/entitlements.passkey.plist`).
5. A signed (and, for release, notarized) app. Apple documents these for
   Mac apps; it does not say that Developer ID builds are supported, and
   that has to be tried on a real signed build.

## What it cannot promise

The passkey syncs through iCloud Keychain. Whoever controls the Apple Account,
or any device signed in to it, can approve the unlock. Whether every device
and sharing path returns the same PRF secret has been seen to differ in one
case and is not settled; enrolment checks the passkey on this Mac only.
A passkey that later returns another secret is refused, never trusted, and
the recovery code still opens everything.
