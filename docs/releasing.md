# Releasing the macOS app

Push a tag named `mac/v<version>`:

```sh
git tag mac/v0.3.0
git push origin mac/v0.3.0
```

The `release-mac` workflow then:

1. builds the vault images on Linux (arm64): the kernel, the vault agent, and the base system, which needs Docker;
2. builds the app on macOS and signs it with the Developer ID, using the hardened runtime and a secure timestamp. The engine helper also gets the virtualization entitlement;
3. notarizes it with Apple and staples the ticket;
4. publishes a GitHub Release with `credential-vault-<version>-macos-arm64.zip` and its SHA-256.

## One-time setup: repository secrets (owner only)

Add these under *Settings → Secrets and variables → Actions*. Never paste them into chats, issues or logs.

| Secret | What it is | How to get it |
|---|---|---|
| `MACOS_SIGN_IDENTITY` | The certificate's full name | `security find-identity -v -p codesigning` shows it, for example `Developer ID Application: Your Name (TEAMID)` |
| `MACOS_CERT_P12_BASE64` | The Developer ID certificate and its private key, base64 | Keychain Access → My Certificates → right-click the Developer ID Application certificate → Export as `.p12` with a strong password, then `base64 -i cert.p12 \| pbcopy`. Delete the `.p12` afterwards |
| `MACOS_CERT_PASSWORD` | The `.p12` export password | The one you chose |
| `NOTARY_KEY_P8_BASE64` | App Store Connect API key, base64 | App Store Connect → Users and Access → Integrations → App Store Connect API → generate a key with the Developer role, download the `.p8` (only possible once), then `base64 -i AuthKey_XXXX.p8 \| pbcopy` |
| `NOTARY_KEY_ID` | The key's ID | Shown next to the key |
| `NOTARY_ISSUER_ID` | The issuer ID | Shown at the top of the keys page |

## Local signed build (optional)

```sh
SIGN_IDENTITY="Developer ID Application: Your Name (TEAMID)" VERSION=0.3.0 ./scripts/build-app.sh
```

macOS may ask once to let `codesign` use the key in your keychain.
