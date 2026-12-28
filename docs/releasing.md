# Releasing

A release goes in this order:

1. the throwaway browser's image, only when its `VERSION` changed;
2. the apps, for macOS and for Windows;
3. the official plugins whose code changed.

The apps come before the plugins. A release build of the app bundles no plugins: it installs each official plugin from that plugin's own GitHub release in this repository and checks it against `SHA256SUMS` and the digests pinned in its `cvplugin.yaml`. So a published plugin reaches every installed app at once, old ones included, and the app is the part that must already be right when it does.

For this release that matters. Until now, updating a plugin in an open vault deleted what that plugin had stored there (stored tokens and SSH keys, clusters, a tool's login). The fix is in the vault's agent, which is part of the app's image, not in a plugin. A plugin update published first would delete that data for everyone who clicks Update before they update the app. Publish the apps, give people the update, then publish the plugins.

The first builds of a new app install the plugin versions published before it, so a new app must work with the plugins that are already out. When a plugin release needs something only a newer app has, set `minApp` in its manifest (see below).

## 1. The throwaway browser's image

Only when `apps/macos/images/loginbox/VERSION` changed. `core/boximage.Version` must say the same version (a test checks it): it is the image the app asks for. Push a tag named `loginbox/v<version>`:

```sh
git tag loginbox/v0.1.1
git push origin loginbox/v0.1.1
```

The `release-loginbox` workflow checks that the tag, `VERSION` and `core/boximage.Version` agree, keeps a copy of the locked Alpine packages in a release of their own (`loginbox-deps-<hash>`), then builds the image for both processors side by side. Each one is built twice and fails unless both builds are byte for byte the same, is packaged once, and the package is checked with the app's own fetcher. When both pass it publishes two releases: `loginbox/v<version>` (Apple silicon) and `loginbox-amd64/v<version>` (Intel Macs and Windows). Neither is marked Latest.

This comes before the apps because an app only uses the image of its own version: an installed image of another version counts as not installed, and until the new one is published the "Open in a throwaway browser" button answers "This version of the throwaway browser is not published yet."

To try the workflow, push a tag like `loginbox/v0.1.1-rc.1`. It publishes prereleases that no app asks for. See `apps/macos/images/loginbox/README.md` for the image itself.

## 2. The apps

### macOS

Push a tag named `macos/v<version>`:

```sh
git tag macos/v0.7.0
git push origin macos/v0.7.0
```

The `release-macos` workflow builds the app twice, side by side on macOS runners: for Apple Silicon (`arm64`) and for Intel (`amd64`). Each one:

1. builds the vault images (kernel and initramfs, pinned downloads, no Docker), the UI and the engine with `make -C apps/macos/packaging app VERSION=<version>`, and checks that no plugins and no test hooks are in the bundle;
2. signs it with the Developer ID, using the hardened runtime, a secure timestamp and `entitlements.release.plist` (virtualization, and the executable memory that compiled plugins need). The Mac build includes the iPhone passkey, registered for `dlebee.github.io`. To let that method enroll, embed a Developer ID provisioning profile as `Contents/embedded.provisionprofile` and sign with `entitlements.passkey.plist` (associated domains). Without the profile, the method stays in the build and reports unavailable;
3. notarizes it with Apple (Apple ID and app-specific password) and staples the ticket;
4. packs it in a DMG (the app next to an Applications shortcut, window from `packaging/macos/dmg`), then signs, notarizes and staples the DMG too.

When both pass, it publishes one GitHub Release with a `.dmg` and a `.zip` for each, and `SHA256SUMS`. Its notes list the pull requests merged since the last app release, by title, so give pull requests clear titles.

To try a release first, push a tag like `macos/v0.11.0-rc.1`. It can point at a pull request's branch. It publishes the same files as a prerelease, which is never marked Latest.

The build installs no plugin and reads no plugin release, so it does not need the new plugin versions to exist.

### Windows

Push a tag named `windows/v<version>`; `windows/v0.1.0-rc.1`, also on a pull request's branch, publishes a prerelease:

```sh
git tag windows/v0.1.0
git push origin windows/v0.1.0
```

The `release-windows` workflow tests and builds the app, checks that no plugins and no test hooks are in it, signs its three programs with Azure Trusted Signing, packs them in an `.msi` and signs that too, and publishes it with a `.zip` and `SHA256SUMS`. An MSI knows only numbers: `0.2.0-rc.1` installs as 0.2.0, and the real 0.2.0 replaces it. It is never marked Latest: that stays the Mac app's release. The runners cannot start VMs, so first run the `vmtest` tests on a PC (`apps/windows/README.md`).

## 3. The plugins

For each official plugin whose code changed, set `version:` in `plugins/<id>/cvplugin.yaml`, merge, then push a tag `plugins/<id>/v<version>`:

```sh
git tag plugins/git/v0.1.0
git push origin plugins/git/v0.1.0
```

The `release-plugin` workflow checks that the tag's version matches the manifest, runs `make -C plugins/<id> dist` twice and fails unless both builds are byte-identical, checks `SHA256SUMS` (every file listed, nothing extra, no placeholder digest left), and publishes the files as the release's assets. Plugin releases are never marked Latest, so the repository's Latest release stays the app.

The official plugins are kubernetes, azure-cli, github-cli, git, digitalocean, linode and wrangler.

### `minApp`

`minApp` in a manifest is one version number. The installer compares it with the version of the app that is running, whichever app that is, and an older app refuses the install or the update and says to update Credential Vault first. A development build skips the check.

The Mac app and the Windows app count their versions separately (the Mac app is at 0.16, the Windows app at 0.3), and both pass their own number to the same check. So one `minApp` cannot ask for a Mac version and a Windows version at once: `minApp: "0.9.0"` means Mac app 0.9.0 or newer, and it also means that no Windows app before a Windows 0.9.0 installs that release. No official plugin sets it today: Git and Kubernetes did (`0.9.0`), which kept them off the Windows app. Check both apps' numbers before setting it.

## Checking the published plugins

The manual `test-release-install` workflow (Actions → Run workflow) installs every official plugin from its GitHub release download, the way the app does, with emulated Touch ID. Nothing under test is built there: it reads what is published. Run it after step 3, from the branch the apps were tagged from: it then shows that the released apps' engine installs the plugin versions that were just published. It no longer comes before the app's tag, so it cannot hold an app release back; what it can catch is a plugin release to fix with a new plugin version.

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

**3. Windows signing**, with the same Azure Trusted Signing account and app registration as k8s-buddy. No secret is stored: Azure trusts this repository's `release-windows` environment.

- An environment named `release-windows` that only tags `windows/v*` may use (Settings → Environments → Deployment branches and tags).
- Repository variables with the same values as in k8s-buddy: `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`, `AZURE_SUBSCRIPTION_ID`, `AZURE_TRUSTED_SIGNING_ENDPOINT`, `AZURE_TRUSTED_SIGNING_ACCOUNT`, `AZURE_TRUSTED_SIGNING_CERTIFICATE_PROFILE`.
- In Azure, on that app registration: a federated credential (Certificates & secrets → Federated credentials → Add → **Other issuer**) with issuer `https://token.actions.githubusercontent.com`, audience `api://AzureADTokenExchange` and exactly this subject, which GitHub makes with the numbers of the account and the repository: `repo:dlebee@36390643/credential-vault@1501389013:environment:release-windows`. The app registration already may sign with the certificate profile.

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
