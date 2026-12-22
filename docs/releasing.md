# Releasing

A release is the official plugins first, then the app. A release build of the app bundles no plugins: it installs each official plugin from that plugin's own GitHub release in this repository and checks it against `SHA256SUMS` and the digests pinned in its `cvplugin.yaml`.

## 1. The plugins

For each official plugin whose code changed, set `version:` in `plugins/<id>/cvplugin.yaml`, merge, then push a tag `plugins/<id>/v<version>`:

```sh
git tag plugins/git/v0.1.0
git push origin plugins/git/v0.1.0
```

The `release-plugin` workflow checks that the tag's version matches the manifest, runs `make -C plugins/<id> dist` twice and fails unless both builds are byte-identical, checks `SHA256SUMS` (every file listed, nothing extra, no placeholder digest left), and publishes the files as the release's assets. Plugin releases are never marked Latest, so the repository's Latest release stays the app.

The official plugins are kubernetes, azure-cli, github-cli, git, digitalocean and linode.

## 2. The app

Push a tag named `macos/v<version>`:

```sh
git tag macos/v0.7.0
git push origin macos/v0.7.0
```

The `release-macos` workflow builds the app twice, side by side on macOS runners: for Apple Silicon (`arm64`) and for Intel (`amd64`). Each one:

1. builds the vault images (kernel and initramfs, pinned downloads, no Docker), the UI and the engine with `make -C apps/macos/packaging app VERSION=<version>`, and checks that no plugins and no test hooks are in the bundle;
2. signs it with the Developer ID, using the hardened runtime, a secure timestamp and `entitlements.release.plist` (virtualization, and the executable memory that compiled plugins need);
3. notarizes it with Apple (Apple ID and app-specific password) and staples the ticket;
4. packs it in a DMG (the app next to an Applications shortcut, window from `packaging/macos/dmg`), then signs, notarizes and staples the DMG too.

When both pass, it publishes one GitHub Release with a `.dmg` and a `.zip` for each, and `SHA256SUMS`. Its notes list the pull requests merged since the last app release, by title, so give pull requests clear titles.

To try a release first, push a tag like `macos/v0.11.0-rc.1`. It can point at a pull request's branch. It publishes the same files as a prerelease, which is never marked Latest.

## Checking the published plugins

The manual `test-release-install` workflow (Actions → Run workflow) installs every official plugin from its GitHub release download, the way the app does, with emulated Touch ID. Run it after publishing plugins and before tagging the app.

## One-time setup (owner only)

The signing setup matches `dlebee/k8s-buddy`, so it's the same certificate, Apple ID and app-specific password. GitHub never shows secret values again once saved, so they have to be added to this repository too, from wherever you keep them (for example 1Password). Never paste them into chats, issues or logs.

**1. An environment named `release`** (Settings → Environments → New environment), with these **secrets**:

| Secret | What it is |
|---|---|
| `MACOS_CERT_P12_BASE64` | The Developer ID Application certificate and its key, exported as `.p12`, then base64-encoded |
| `MACOS_CERT_PASSWORD` | The `.p12` password |
| `AC_APPLE_ID` | The Apple ID used for notarization |
| `AC_APP_PASSWORD` | An app-specific password for that Apple ID (appleid.apple.com → Sign-In and Security) |

You can set them from a terminal, where each command prompts for the value without echoing it:

```sh
gh secret set MACOS_CERT_P12_BASE64 --env release --repo dlebee/credential-vault
gh secret set MACOS_CERT_PASSWORD  --env release --repo dlebee/credential-vault
gh secret set AC_APPLE_ID          --env release --repo dlebee/credential-vault
gh secret set AC_APP_PASSWORD      --env release --repo dlebee/credential-vault
```

**2. Repository variables** (not secret): `MACOS_SIGNING_IDENTITY` and `AC_TEAM_ID`, with the same values as in k8s-buddy.

## Local signed build (optional)

```sh
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" VERSION=0.3.0 ./scripts/build-app.sh
```

macOS may ask once to let `codesign` use the key in your keychain.

## The Claude Desktop extension

Released on its own, from the same signing secrets:

1. Push a tag `claude-desktop-extension/v<version>` (for example `claude-desktop-extension/v1.0.0`). The `release-desktop-extension` workflow builds `credential-vault.mcpb`, signs it with the Developer ID certificate (`mcpb sign`, with the Developer ID intermediate), fails unless `mcpb verify` says `Signature is valid` (trusted, not self-signed), and publishes it with `SHA256SUMS`.
2. Copy the JSON from the job summary into `src/cmd/cv/manifest/desktop-extension.json`.
3. Release the app (`macos/v*`). That app downloads and checks the pinned extension when you click **Add to Claude Desktop**.

See [mcp.md](mcp.md#claude-desktop-one-button).
