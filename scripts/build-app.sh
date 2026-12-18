#!/bin/sh
# Builds build/credential-vault.app: the SwiftUI app, with the Go engine as a
# helper app inside it (Contents/Helpers/credential-vault.app). The engine is
# what asks for Touch ID, and macOS names the prompt after the asking app's
# bundle, so the helper carries the product name and icon.
#
# Signing: ad hoc by default (local use). With SIGN_IDENTITY set (for example
# "Developer ID Application: Name (TEAMID)"), signs for distribution with the
# hardened runtime and a secure timestamp, ready for notarization.
# VERSION sets the app version (default 0.1.0).
set -eu
cd "$(dirname "$0")/.."
VERSION="${VERSION:-0.1.0}"
BUILD="${BUILD_NUMBER:-1}"
make build
[ -f build/images/initramfs.gz ] || ./scripts/build-images.sh
(cd src/macos/app && swift build -c release)

APP=build/credential-vault.app
HELPER="$APP/Contents/Helpers/credential-vault.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources" "$HELPER/Contents/MacOS" "$HELPER/Contents/Resources"
cp src/macos/app/.build/release/CredentialVault "$APP/Contents/MacOS/CredentialVault"
cp bin/cv "$HELPER/Contents/MacOS/credential-vault"
cp src/macos/app/icon/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cp src/macos/app/icon/AppIcon.icns "$HELPER/Contents/Resources/AppIcon.icns"

plist() { # path executable bundle-id extra
  cat > "$1" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>credential-vault</string>
  <key>CFBundleDisplayName</key><string>credential-vault</string>
  <key>CFBundleIdentifier</key><string>$3</string>
  <key>CFBundleExecutable</key><string>$2</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$BUILD</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>$4
</dict></plist>
PLIST
}
plist "$APP/Contents/Info.plist" CredentialVault io.github.dlebee.credential-vault ""
plist "$HELPER/Contents/Info.plist" credential-vault io.github.dlebee.credential-vault.engine "
  <key>LSUIElement</key><true/>"

if [ -f build/images/initramfs.gz ]; then
  mkdir -p "$HELPER/Contents/Resources/vm"
  rm -f "$HELPER/Contents/Resources/vm/base.ext4" # no base image since lab e16
  for f in Image initramfs.gz SHA256SUMS; do
    cp -c build/images/$f "$HELPER/Contents/Resources/vm/$f" 2>/dev/null || cp build/images/$f "$HELPER/Contents/Resources/vm/$f"
  done
else
  echo "warning: no vault images; run scripts/build-images.sh first" >&2
fi

# Sign inside-out: helper (with the virtualization entitlement), then the app.
if [ -n "${SIGN_IDENTITY:-}" ]; then
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp --entitlements src/macos/vm/vm.entitlements "$HELPER"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp "$APP"
else
  codesign --force --sign - --entitlements src/macos/vm/vm.entitlements "$HELPER"
  codesign --force --sign - "$APP"
fi
codesign --verify --deep --strict "$APP"
echo "built $APP ($VERSION)"
