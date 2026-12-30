# Notes for coding agents

## Local copies of the app

A local copy opened for someone to try must be a test build, with the "Skip (test build)" button in the recovery code check. The plain `make -C apps/macos/packaging app` build doesn't have it. On a Mac, from the root of the repository:

```sh
make -C apps/macos/packaging app
APP="apps/macos/packaging/out/Credential Vault.app"
pins=$(sh apps/macos/packaging/image-pins.sh "$APP/Contents/Resources/images" "$(uname -m | sed s/x86_64/amd64/)")
pages=$(sh apps/macos/packaging/page-pin.sh "$APP/Contents/Resources/ui")
go build -tags "production fakes" -ldflags "-X main.appVersion=dev -X github.com/dlebee/credential-vault/apps/bootsum.pinned=$pins -X github.com/dlebee/credential-vault/apps/bootsum.pages=$pages" -o "$APP/Contents/MacOS/CredentialVault" ./apps/macos/app
make -C apps/macos/packaging sign
strings -a "$APP/Contents/MacOS/CredentialVault" | grep -o "Skip (test build)"
open -n --env CV_ROOT="$HOME/.cv-test-local" "$APP"
```

- The `strings` line must print the button's name. If it prints nothing, don't open the copy.
- Always set `CV_ROOT` to a test folder, never to `~/.cv`: that is the installed app's data.
- Never release this build. `check-nofakes.sh` refuses it.
