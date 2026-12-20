# biometric

Port for asking the person at the machine to approve one action with biometrics. On macOS the dialog is Touch ID, drawn by the operating system. `Request.Reason` is the text that dialog shows.

The core talks only to `Approver`. A release build supplies a real implementation. Tests supply `core/fakes/biometric`, compiled only with the `fakes` build tag.

## API

```go
type Approver interface {
    Approve(ctx context.Context, req Request) (Result, error)
}

type Request struct {
    Vault  string // which vault, maybe empty; not shown on its own
    Reason string // exact dialog text
}

const (
    Approved    Result = "approved"
    Cancelled   Result = "cancelled"
    TimedOut    Result = "timed-out"
    Unavailable Result = "unavailable"
)
```

`Approve` returns a valid `Result` and a nil error when the dialog produces an answer:

| Result | Meaning |
|---|---|
| `Approved` | The person authenticated and allowed the request. |
| `Cancelled` | The person dismissed the dialog. |
| `TimedOut` | The biometric prompt timed out. |
| `Unavailable` | This machine cannot prompt (no sensor, or none enrolled). |

A non-nil error means there is no answer. Check the error before the result. The zero `Result` is unset, and `Valid` reports false for it, so ignoring the error cannot look like an approval.

`Request.Validate` accepts a reason of at most `MaxReasonLen` (300) Unicode code points. It returns one of:

| Error | When |
|---|---|
| `ErrReasonEmpty` | The reason is empty. |
| `ErrReasonTooLong` | Longer than 300 code points, or longer than 300 code points can be in UTF-8 (1200 bytes). |
| `ErrReasonUTF8` | The reason is not valid UTF-8. |
| `ErrReasonControl` | A control character, a bidirectional override, or a line or paragraph separator. |

`Vault` is not validated. Put every word the person must read into `Reason`.

Context cancellation is an error (`ctx.Err()`), including when the caller withdraws the dialog while it is up. That is separate from `TimedOut`, which is the operating system's own prompt timeout, and from `Cancelled`, which is the person dismissing the dialog.

Implementations show `Reason` unchanged. They call `Validate` first and do not present a request that fails it. They do not present a request whose context is already done.

## Decisions

- The reason limit is a rejection, so the dialog always shows the full sentence the caller submitted. Cutting a reason to 300 characters could drop the real action off the end.
- Length is counted in Unicode code points (`utf8.RuneCountInString`), which matches "characters" in the dialog and in JSON Schema `maxLength`.
- Strings longer than 1200 bytes are rejected before they are scanned. A 300-code-point UTF-8 string cannot be longer than that.
- Control characters are `unicode.IsControl` (category Cc): NUL, tab, newline, DEL, and the C1 controls. Newlines would add a line to the system dialog.
- Bidirectional overrides (U+061C, U+200E, U+200F, U+202A–U+202E, U+2066–U+2069) and the line and paragraph separators (U+2028, U+2029) are refused under `ErrReasonControl`. They can make the dialog show different words than the caller wrote. Zero-width joiners are allowed so an emoji sequence in a reason still passes.
- An empty reason is refused. A blank Touch ID dialog asks the person to approve something they cannot read.
- `Result` is a string. The four constants are the only valid values. The zero value is `""`, not `Approved`.
- `Vault` is metadata for the caller and the audit log. The operating system dialog receives `Reason` only, which is how Touch ID works today: the app builds one sentence and the system draws it.

## Open issues

- Whitespace-only reasons pass. A reason of `" "` is a blank dialog in practice.
- Grapheme clusters are not the unit of length. A family emoji joined with U+200D counts as several code points.
- `Vault` is unchecked. A later UI that shows the vault name beside the dialog will need its own rules.
- The real LocalAuthentication approver is a macOS app piece (plan milestone M6). It should follow the contract on `Approver` in `biometric.go`.
- Other format characters (word joiner, zero-width space, BOM) are still allowed. They are rare in a reason and easy to widen the refusal set later if a prompt is ever spoofed with them.
