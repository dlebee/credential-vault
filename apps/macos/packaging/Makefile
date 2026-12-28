# Builds Credential Vault.app into out/. Never launches the app.
#   make app              for this Mac
#   make app ARCH=amd64   for Intel Macs (arm64: Apple silicon)

ROOT := $(abspath ../../..)
OUT := $(abspath out)
APP := $(OUT)/Credential Vault.app
MACOS := $(APP)/Contents/MacOS
RES := $(APP)/Contents/Resources
VERSION ?= dev
# Relying party for the iPhone passkey. Empty keeps registration off.
PASSKEY_RP ?= dlebee.github.io
# The vault images and native libraries read it too.
ARCH ?= $(shell uname -m | sed s/x86_64/amd64/)
export ARCH
# Info.plist needs a numeric version; a dev build reports the next release,
# and 0.11.0-rc.1 reports 0.11.0.
PLIST_VERSION := $(if $(filter dev,$(VERSION)),0.2.0,$(firstword $(subst -, ,$(VERSION))))
BUILD_NUMBER ?= 1

# Official catalog plugins. A dev build bundles them, built from this
# checkout, so the catalog installs without published releases.
DEV_PLUGINS := kubernetes azure-cli github-cli git digitalocean linode wrangler

.PHONY: app release ui images native bins devplugins bundle sign check clean

app: ui images native bins devplugins bundle sign check
	@echo "built $(APP) (not launched)"

# Always rebuilds the UI, so the bundle carries the current source and version.
ui:
	cd "$(ROOT)/ui" && { [ -d node_modules ] || npm ci; } && CV_VERSION=$(VERSION) npm run build

images:
	@if [ -d "$(ROOT)/apps/macos/images" ]; then \
		$(MAKE) -C $(ROOT)/apps/macos/images; \
	else \
		echo "note: apps/macos/images is not present; skipping image build"; \
	fi

native:
	$(MAKE) -C $(ROOT)/apps/macos/native

# The app is linked with the digests of the vault images it is bundled
# with, and boots no others, and with one digest over its pages, and
# serves no others (apps/bootsum). It is built after the images and the UI.
bins: images ui
	@mkdir -p "$(OUT)"
	# production: Wails leaves out web inspection and its development server,
	# and the app refuses to boot images, or to show pages, it has no digest
	# for.
	cd $(ROOT) && pins=$$(sh apps/macos/packaging/image-pins.sh apps/macos/images/out $(ARCH)) && \
		pages=$$(sh apps/macos/packaging/page-pin.sh ui/dist) && \
		CGO_ENABLED=1 GOOS=darwin GOARCH=$(ARCH) go build -tags production -ldflags "-X main.appVersion=$(VERSION) -X main.passkeyRP=$(PASSKEY_RP) -X github.com/dlebee/credential-vault/apps/bootsum.pinned=$$pins -X github.com/dlebee/credential-vault/apps/bootsum.pages=$$pages" -o "$(OUT)/CredentialVault" ./apps/macos/app
	cd $(ROOT) && CGO_ENABLED=1 GOOS=darwin GOARCH=$(ARCH) go build -o "$(OUT)/cv" ./cmd/cv

devplugins:
	@rm -rf "$(OUT)/dev-plugins"
	@if [ "$(VERSION)" = "dev" ]; then \
		for id in $(DEV_PLUGINS); do \
			$(MAKE) -s -C "$(ROOT)/plugins/$$id" dist DIST="$(OUT)/dev-plugins/$$id" || exit 1; \
		done; \
	fi

bundle:
	rm -rf "$(APP)"
	mkdir -p "$(MACOS)" "$(RES)/ui" "$(RES)/images"
	cp "$(OUT)/CredentialVault" "$(MACOS)/CredentialVault"
	cp "$(OUT)/cv" "$(MACOS)/cv"
	cp "$(ROOT)/src/macos/app/icon/AppIcon.icns" "$(RES)/AppIcon.icns"
	sed -e "s|<string>0.2.0</string>|<string>$(PLIST_VERSION)</string>|" -e "s|<string>BUILD_NUMBER</string>|<string>$(BUILD_NUMBER)</string>|" Info.plist > "$(APP)/Contents/Info.plist"
	@if [ -d "$(ROOT)/ui/dist" ]; then \
		cp -R "$(ROOT)/ui/dist/." "$(RES)/ui/"; \
	else \
		echo "ui/dist is missing; run make ui" >&2; exit 1; \
	fi
	@if [ -d "$(ROOT)/apps/macos/images/out" ]; then \
		cp -R "$(ROOT)/apps/macos/images/out/." "$(RES)/images/"; \
	elif [ -f "$(ROOT)/apps/macos/images/Image" ]; then \
		cp "$(ROOT)/apps/macos/images/Image" "$(ROOT)/apps/macos/images/initramfs.gz" "$(RES)/images/" 2>/dev/null || true; \
	elif [ -f "$(ROOT)/build/images/Image" ]; then \
		cp "$(ROOT)/build/images/Image" "$(ROOT)/build/images/initramfs.gz" "$(RES)/images/"; \
	else \
		echo "note: no kernel/initramfs found; Resources/images is empty"; \
	fi
	@if [ "$(VERSION)" = "dev" ] && [ -d "$(OUT)/dev-plugins" ]; then \
		cp -R "$(OUT)/dev-plugins" "$(RES)/dev-plugins"; \
		echo "dev build: bundled plugins $(DEV_PLUGINS)"; \
	fi

sign:
	codesign --force --sign - "$(MACOS)/cv"
	codesign --force --sign - --entitlements entitlements.plist "$(MACOS)/CredentialVault"
	codesign --force --sign - --entitlements entitlements.plist "$(APP)"
	codesign --verify --deep --strict "$(APP)"

check:
	sh ./check-nofakes.sh "$(MACOS)/CredentialVault" "$(MACOS)/cv"
	sh ./check-nodevtools.sh "$(MACOS)/CredentialVault"
	sh ./check-imagepins.sh "$(MACOS)/CredentialVault" "$(RES)/images" $(ARCH)
	sh ./check-pagepin.sh "$(MACOS)/CredentialVault" "$(RES)/ui"
	sh "$(ROOT)/third_party/vz/check.sh"
	sh ./check-entitlements.sh "$(MACOS)/CredentialVault" "$(MACOS)/cv" "$(APP)"
	@if [ -n "$(PASSKEY_RP)" ]; then \
		strings "$(MACOS)/CredentialVault" | grep -F "$(PASSKEY_RP)" >/dev/null || { \
			echo "check: CredentialVault is missing passkeyRP $(PASSKEY_RP)" >&2; exit 1; \
		}; \
	fi

# Documents Developer ID signing and notarization. Does not run them.
release:
	@echo "Release signing is not run by this target. After make app:"
	@echo ""
	@echo "  SIGN_IDENTITY='Developer ID Application: Name (TEAMID)'"
	@echo "  codesign --force --sign \"\$$SIGN_IDENTITY\" --options runtime --timestamp \"$(MACOS)/cv\""
	@echo "  codesign --force --sign \"\$$SIGN_IDENTITY\" --options runtime --timestamp --entitlements entitlements.release.plist \"$(MACOS)/CredentialVault\""
	@echo "  codesign --force --sign \"\$$SIGN_IDENTITY\" --options runtime --timestamp --entitlements entitlements.release.plist \"$(APP)\""
	@echo "  codesign --verify --deep --strict \"$(APP)\""
	@echo ""
	@echo "  ditto -c -k --keepParent \"$(APP)\" \"$(OUT)/CredentialVault.zip\""
	@echo "  xcrun notarytool submit \"$(OUT)/CredentialVault.zip\" --keychain-profile CV_NOTARY --wait"
	@echo "  xcrun stapler staple \"$(APP)\""
	@echo ""
	@echo "The helper cv is signed with no entitlements. It does not run VMs."
	@echo "The app needs entitlements.release.plist: virtualization for VMs,"
	@echo "and executable memory for compiled plugins."
	@echo "With a Developer ID provisioning profile that has Associated Domains,"
	@echo "embed it as Contents/embedded.provisionprofile and sign with"
	@echo "entitlements.passkey.plist so the iPhone passkey can enroll."
	@echo "The sealer stores a CryptoKit blob in a file and needs no"
	@echo "keychain-access-groups. Do not put that entitlement on an ad hoc"
	@echo "build: macOS kills the process at launch."

clean:
	rm -rf "$(OUT)"
