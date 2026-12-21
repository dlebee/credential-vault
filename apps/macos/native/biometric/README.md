# biometric

LocalAuthentication approver for `core/ports/biometric`. The dialog is
Touch ID only: policy `deviceOwnerAuthenticationWithBiometrics`, empty
fallback title, reuse duration 0. `Request.Reason` is the dialog text,
unchanged. The engine puts the vault and the paired app in that sentence.

```go
approver := biometric.New() // core/ports/biometric.Approver
res, err := approver.Approve(ctx, biometric.Request{Vault: "prod", Reason: "unlock prod"})
```

## Build and test

```bash
make -C apps/macos/native biometric
go test -race -count=1 ./apps/macos/native/biometric
```

Without the make target, compile fails with:
`libcvbiometric.a missing; run make -C apps/macos/native biometric`.

Automated tests fake the native evaluator. They do not show Touch ID.

Manual tests (owner only):

```bash
go test -tags manual -count=1 -timeout 2m ./apps/macos/native/biometric -run Manual
```

- `TestManualApproveTouch` — reason starts with `LAB TEST: please TOUCH`
- `TestManualCancel` — reason starts with `LAB TEST: please CANCEL`
- `TestManualDeadlineWithdraws` — the prompt is invalidated when the wait ends

## Result mapping

| Native outcome | Port |
| --- | --- |
| success | `Approved` |
| user cancel (lab e07: `Canceled by user`) | `Cancelled` |
| system cancel, app cancel | `Cancelled`, or `ctx.Err()` if the caller withdrew the dialog |
| authentication failed | `Cancelled` |
| context deadline or cancel | `LAContext.invalidate`, then `ctx.Err()` |
| no sensor, none enrolled | `Unavailable` |
| lockout | `Unavailable` |

`Request.Validate` runs first. An invalid reason or a context that is
already done never shows a dialog. One prompt is shown at a time.

## Decisions

- Cancel behaviour follows lab e07 and `src/macos/enclave`: pending
  `LAContext` values are stored by token; `invalidate` withdraws them.
- Passcode fallback is off. `deviceOwnerAuthentication` is not used.
- Context withdrawal is an error, matching the port. The OS does not
  report a separate Touch ID timeout on this path.

## Open issues

- A Mac with Touch ID hardware but a closed lid uses the paired
  keyboard's sensor when one is present; that is left to the OS.

## Mac password

`Approve` is biometry only. `ApproveOrPassword` (not in the port) accepts
Touch ID or the Mac login password, shows "Use Mac password", and appends
"Touch ID or your Mac password." to the reason. Callers pick it from the
installation's unlock methods (they are global, not per vault).
