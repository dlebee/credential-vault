# sealer

Port for a sealing key that stays inside its implementation. On macOS that implementation is a Secure Enclave key gated by Touch ID. Tests use `core/fakes/sealer`.

Callers store a `KeyRef` and a wrapped blob. They never see key bytes.

## API

```go
type Sealer interface {
    CreateKey(ctx context.Context, label string) (KeyRef, error)
    Wrap(ctx context.Context, key KeyRef, plaintext []byte) ([]byte, error)
    Unwrap(ctx context.Context, key KeyRef, wrapped []byte, reason string) ([]byte, error)
    Delete(ctx context.Context, key KeyRef) error
}
```

`KeyRef` is `{ID, Label}` with JSON fields `id` and `label`. Both parts are required on later calls. The label is the vault name.

`Wrap` seals with the public key. `Unwrap` calls an `Approver` once per call:

```go
Approve(ctx, Request{Vault, Reason}) (Result, error)
```

`Request.Vault` is the key label. `Request.Reason` is the `reason` argument. The blob is returned only when `Result.Decision` is `Approved` (`"approved"`). `Cancelled` (`"cancelled"`) and `TimedOut` (`"timedout"`) become `ErrNotApproved`. The zero `Decision` is a refusal too.

| Error | When |
|---|---|
| `ErrNotApproved` | The fresh prompt was not `Approved`. |
| `ErrKeyInvalidated` | Biometric enrolment changed after `CreateKey`. `Delete` still works. |
| `ErrUnknownKey` | The reference is empty, unknown, or the label does not match. |
| `ErrNoBiometry` | This Mac has no usable Touch ID: no sensor, none paired, or no fingerprint enrolled. Only those causes; `CreateKey` and `Unwrap`. |
| `ErrEnclave` | Any other Secure Enclave or OS failure, with the OS detail wrapped. |

## Decisions

- The sealer asks for approval itself, on every unwrap, so a vault cannot unwrap with a cached "yes".
- `CreateKey` and `Wrap` do not prompt. Wrapping only needs the public key, which matches a Secure Enclave key that can be sealed to while locked.
- Cancel and timeout share `ErrNotApproved`. The decision word is in the error text (`ErrNotApproved` unwraps with `errors.Is`). Callers that must tell them apart record the `Result` in their own approver.
- Enrolment change and deletion are different. An invalidated key still has a reference, so recovery can tell "the fingerprint changed" from "there is no such key".
- `KeyRef` carries no public or private key. Persistence is the id and the label only.
- `core/ports/biometric` is not in this tree. `approval.go` holds the stand-in `Approver`, `Request`, `Result`, and `Decision` with the shape the biometric port is expected to export.

## Open issues

- Replace `approval.go` with `core/ports/biometric` when that package lands. Keep `Approve(ctx, Request{Vault, Reason}) (Result, error)`, the `Vault` and `Reason` fields, and the `Approved` / `Cancelled` / `TimedOut` outcomes.
- `ErrNotApproved` does not carry a typed decision. The outcome is only in the error string.
- No cap on plaintext size. Callers (the vault) should bound secrets before `Wrap`.
- The wire format of a wrapped blob is part of each implementation, not of this port. The fake's format is documented in `core/fakes/sealer`.
