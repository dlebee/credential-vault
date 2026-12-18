# Releasing the macOS app

Push a tag named `mac/v<version>`:

```sh
git tag mac/v0.3.0
git push origin mac/v0.3.0
```

The `release-mac` workflow then:

1. builds the vault images on Linux (arm64), with no Docker: the kernel and the initramfs (the vault agent, mke2fs and the agent's TLS roots, extracted from the pinned `certs` runtime). There is no base image: plugins bring their runtimes when they're added;
2. builds the app on macOS and signs it with the Developer ID, using the hardened runtime and a secure timestamp. The engine helper also gets the virtualization entitlement;
3. notarizes it with Apple (Apple ID and app-specific password) and staples the ticket;
4. packs it in a DMG (the app next to an Applications shortcut, window from `packaging/macos/dmg`), then signs, notarizes and staples the DMG too;
5. publishes a GitHub Release with the `.dmg`, a `.zip`, and `SHA256SUMS`.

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
3. Release the app (`mac/v*`). That app downloads and checks the pinned extension when you click **Add to Claude Desktop**.

See [mcp.md](mcp.md#claude-desktop-one-button).
