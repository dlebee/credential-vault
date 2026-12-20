# biometric fake

Scripted Touch ID for tests. It implements `core/ports/biometric.Approver`. Every file that defines the fake is built only with `-tags fakes`. A release build does not pass that tag, so this package is not in the binary. `scripts/check-nofakes.sh` builds a sample without the tag and checks that with `go tool nm`.

```bash
go test -race -tags fakes ./core/fakes/biometric/...
sh core/fakes/biometric/scripts/check-nofakes.sh
```

## API

```go
a := biometric.New()                 // empty script: Approve returns Cancelled
a.Script(biometric.Approved, biometric.TimedOut)
a.SetDelay(20 * time.Millisecond)    // optional; zero waits nothing
a.SetOnPrompt(func(req biometric.Request) { /* dialog is up */ })

res, err := a.Approve(ctx, biometric.Request{Vault: "prod", Reason: "unlock prod"})
shown := a.Requests()                // every dialog that was shown, in order
left := a.Queued()                   // scripted results still waiting
```

Import it as `github.com/dlebee/credential-vault/core/fakes/biometric`. The package name is `biometric`, same as the port; alias one of them at the call site.

`Approve` returns `(Result, nil)` for a finished dialog. An empty queue yields `Cancelled`. `TimedOut` and `Unavailable` are scripted results, not errors.

A non-nil error means the dialog produced no answer:

- `Request.Validate` failed (nothing is recorded, the queue is unchanged).
- `ctx` was already cancelled or past its deadline (same: not recorded, queue unchanged).
- `ctx` ended while the fake was waiting out its delay. The request is recorded, because the dialog was shown, and the scripted result reserved for that dialog is discarded.
- `Approve` was called on a nil approver or with a nil context.

`SetOnPrompt` runs after the request is recorded and before the delay, without the fake's lock held. Tests use it to cancel `ctx` once the dialog is up. The hook may call `Requests` and `Queued`. It must not call `Approve`.

`Requests` returns a copy. The fake is safe for concurrent `Approve`, `Script`, `SetDelay`, `SetOnPrompt`, `Requests`, and `Queued`.

## Decisions

- The default answer is `Cancelled`. A test that forgets to script a prompt fails closed, as a dismissed dialog, instead of unlocking a vault.
- The result is reserved when the dialog is shown, under the lock, so two concurrent prompts cannot be handed the same scripted answer. If the caller withdraws that prompt, the reserved answer is dropped rather than given to the next prompt.
- Invalid reasons and an already-finished context do not reserve a result. A retry after fixing the reason, or after using a live context, still sees the scripted answer.
- Delay is one duration for every following prompt, default zero. Tests stay under the 100 ms sleep cap; the fake itself will wait as long as it is told, and context cancellation ends the wait.
- The fake calls `Request.Validate` from the port and does not keep a second copy of the character rules.
- There is no exported field for the queue or the log. Concurrent tests would race on fields. Methods take the mutex.
- The check script clears `GOFLAGS` and passes `-tags=` so a parent `go test -tags fakes` cannot leak into the sample build. It requires the port's symbols in `go tool nm` output before it will accept an empty fake-symbol search. The pattern is the fake import path followed by a dot, so the sample's own path (`.../biometric/testdata/...`) does not count as the fake package.
- Without the tag, `go list` reports no Go files for this package and `go build` fails because the build constraints exclude them. The untagged check test is an external test, so `go list` itself still exits 0. `go list -tags fakes` must name `approver.go`.

## Open issues

- Concurrent prompts all proceed. A real Touch ID sensor is one device and may serialize or reject a second prompt. This fake does not. Callers that need a single in-flight dialog have to enforce it above the port. Whether the real macOS approver serializes is undecided.
- Delay is not per scripted result. A test that wants "the third prompt is slow" sets the delay around that call.
- The fake cannot script a transport error distinct from the four results. A missing sensor is `Unavailable`.
- `scripts/check-nofakes.sh` depends on `go` and `go tool nm` symbol text containing the full import path. A stripped release binary would need a different check; this sample is built with default flags so the symbols stay.
