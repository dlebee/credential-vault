# prompt

Port for the app's native secure prompt. `plugin.wasm` asks with `askSecret`. The engine shows this dialog and writes the typed bytes to a daemon channel. The bytes never go back to `plugin.wasm`.

The recovery code unlocks every vault. Like `askSecret`, it is shown and typed only in native app windows.

```go
type Prompter interface {
    AskSecret(ctx context.Context, req Request) ([]byte, error)
    ShowRecoveryCode(ctx context.Context, code []byte) error
    AskRecoveryCode(ctx context.Context) ([]byte, error)
    CheckRecoveryCode(ctx context.Context, code []byte) error
    ShowPairingCode(ctx context.Context, name string, code []byte) error
}
```

`Request` is `{Vault, Plugin, Reason, Label}`. Each field is required, at most 300 characters, and must not contain a control character. `Choose` is optional: the title of a button next to the field. Pressing it is `ErrChoose`, and the engine then shows its lists.

`AskSecret` returns the typed value, or `ErrCancelled` when the person dismisses the dialog. The caller owns the slice and wipes it after the write.

`ShowRecoveryCode` shows the code once. The code stays hidden until **Show (make sure no one is watching)**, and Continue stays disabled until **I've written it down somewhere that isn't this Mac** is ticked. `AskRecoveryCode` is the native secure entry used by recover. `CheckRecoveryCode` asks for two randomly chosen words of the 12 (by position, such as word 3 and word 9) and returns nil only when both match (constant-time compare), `ErrCancelled` on cancel, and `ErrMismatch` on a wrong answer. These calls wipe nothing themselves; the engine zeros the buffers after use.

`ShowPairingCode` shows an MCP pairing code once. `name` is the paired app. The code never crosses the UI bridge. Cancel is `ErrCancelled`.

`HostReviewer` is optional. `ReviewHosts` shows a `HostReview` (vault, plugin name, every address one per line, the plugin's reason labeled as its words, and a short fingerprint of the list) with Continue and Cancel. It returns nil on Continue, `ErrCancelled` on Cancel, and `ErrUnavailable` when the window cannot be shown here. The rules store uses it when a plugin asks for more addresses than one Touch ID text can name: the person reviews the list in this window, then one Touch ID names the count and the same fingerprint. Without it, the store asks Touch ID in parts that each name their addresses.

`Picker` is optional. `Pick` shows a `PickRequest`, a list with a search field and an optional menu of groups, and returns the index of the chosen row, or `ErrCancelled`. The engine uses it for a password manager's accounts, items and fields. It is plain data: the engine makes names that someone else wrote safe to show.

Tests use `core/fakes/prompt` with `-tags fakes`. This package does not import a fakes package.

## Decisions

- The prompt is a port so the engine can run headless. The real macOS dialog is supplied by the app.
- Cancel is a sentinel, not an empty value, so a cancelled prompt cannot be mistaken for an empty secret.
- The recovery code never crosses the UI bridge. Setup, rotate, and recover all go through this port.
- The MCP pairing code never crosses the UI bridge. `ShowPairingCode` is the only place it is shown.

## Open issues

- The real macOS prompt lives in `apps/macos/native/prompt`. The app supplies it.
