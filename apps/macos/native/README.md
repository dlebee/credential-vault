# native

macOS implementations of the core ports: Touch ID, the Secure Enclave
sealer, the native secret and recovery prompts, security keys, and the
iPhone passkey.

| Package | Constructor | Port |
| --- | --- | --- |
| `biometric` | `biometric.New()` | `core/ports/biometric.Approver` |
| `sealer` | `sealer.New(approver)` | `core/ports/sealer.Sealer` |
| `prompt` | `prompt.New()` | `core/ports/prompt.Prompter` |
| `fido2` | `fido2.New()` | `core/ports/fido2.Token` |
| `passkey` | `passkey.New()` | `core/ports/passkey.Passkey` |

The app wires `engine.New` with those constructors. Build constraint for
the native calls: `darwin && cgo`.

## Build

Swift is compiled to a static library per package, then linked through
cgo, the same way as `src/macos/enclave`.

```bash
make -C apps/macos/native
go vet ./apps/macos/native/...
go test -race -count=1 ./apps/macos/native/...
```

`go build` or `go test` with no prior `make` fails at compile time with
an error that names the make target (`biometric`, `sealer`, or `prompt`).

The automated tests never show Touch ID, a dialog, or a window. They
exercise result mapping, label rules, zeroing, and error mapping with
the native calls behind a small interface.

`.gitignore` in this directory ignores the built `lib*.a` files.

## Manual tests

The owner runs these. They are behind the `manual` build tag and are
not part of the command above. Prompt text starts with
`LAB TEST: please TOUCH` or `LAB TEST: please CANCEL`.

```bash
make -C apps/macos/native
go test -tags manual -count=1 -timeout 2m ./apps/macos/native/biometric -run Manual
go test -tags manual -count=1 -timeout 3m ./apps/macos/native/sealer -run Manual
go test -tags manual -count=1 -timeout 3m ./apps/macos/native/prompt -run Manual
```

The sealer stores a CryptoKit `dataRepresentation` blob in a 0600 file.
No keychain entitlement is required. The manual sealer test uses a
temporary `CV_HOME`.

## Decisions

- One process: Swift `@_cdecl` functions, no helper, as lab e08 proved.
- Touch ID cancel and context withdrawal reuse lab e07:
  `LAContext.invalidate`, and a withdrawn token is remembered so the
  result is not reported as a user cancel.
- Sealer keys are CryptoKit enclave blobs in files under the app root,
  matching the previous app. No keychain access group.

## Open issues

- Prompt panels need an AppKit run loop on the main thread. The app
  piece owns `NSApplication`. Manual prompt tests start a private loop.
