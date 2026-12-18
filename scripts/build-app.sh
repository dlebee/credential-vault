#!/bin/sh
# Builds build/credential-vault.app: the SwiftUI app with the Go engine (cv)
# inside it. Ad-hoc signed for local use.
set -eu
cd "$(dirname "$0")/.."
make build
[ -f build/images/initramfs.gz ] || ./scripts/build-images.sh
(cd src/macos/app && swift build -c release)
APP=build/credential-vault.app
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp src/macos/app/.build/release/CredentialVault "$APP/Contents/MacOS/CredentialVault"
cp bin/cv "$APP/Contents/MacOS/cv"
cp src/macos/app/icon/AppIcon.icns "$APP/Contents/Resources/AppIcon.icns"
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleName</key><string>credential-vault</string>
  <key>CFBundleDisplayName</key><string>credential-vault</string>
  <key>CFBundleIdentifier</key><string>io.github.dlebee.credential-vault</string>
  <key>CFBundleExecutable</key><string>CredentialVault</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundleShortVersionString</key><string>0.1.0</string>
  <key>CFBundleVersion</key><string>1</string>
  <key>LSMinimumSystemVersion</key><string>14.0</string>
  <key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
if [ -f build/images/base.ext4 ]; then
  mkdir -p "$APP/Contents/Resources/vm"
  for f in Image initramfs.gz base.ext4 SHA256SUMS; do cp -c build/images/$f "$APP/Contents/Resources/vm/$f" 2>/dev/null || cp build/images/$f "$APP/Contents/Resources/vm/$f"; done
else
  echo "warning: no vault images; run scripts/build-images.sh first" >&2
fi
codesign -s - -f --entitlements src/macos/vm/vm.entitlements "$APP/Contents/MacOS/cv"
codesign -s - -f "$APP"
echo "built $APP"
