# prompt

Native windows for `core/ports/prompt`. AppKit only, no SwiftUI.

```go
p := prompt.New() // core/ports/prompt.Prompter
secret, err := p.AskSecret(ctx, prompt.Request{Vault: "prod", Plugin: "Linode", Reason: "…", Label: "API token"})
err = p.ShowRecoveryCode(ctx, code)
code, err = p.AskRecoveryCode(ctx)
err = p.CheckRecoveryCode(ctx, code)
err = p.ShowPairingCode(ctx, "Cursor", code)
```

## Windows

- **AskSecret** — a small panel drawn by the app, matching
  `docs/rewrite/screens/DSecret.dc.html`. Title and field label come
  from the plugin (`Plugin`, `Label`). The vault name and reason are
  shown. The field is `NSSecureTextField`. Secure Keyboard Entry is on
  while the panel has focus. The value is returned as `[]byte`. Copies
  inside this package are zeroed. The value is never logged. With
  `Choose` set there is a button of that name next to the field; pressing
  it is `ErrChoose`.
- **Pick** — a list to choose one row from, such as 1Password's items.
  The cursor starts and stays in the search field. Every key narrows the
  list to the rows with all the typed words, in any order, anywhere in the
  name or the group (the second line, without groups), ignoring case and
  accents. The first row is always selected; arrows move it; Return or a
  double-click chooses, Esc cancels. With groups, a menu narrows it too.
- **ShowRecoveryCode** — a sheet showing the 12 recovery words once,
  numbered in a grid. The words stay hidden until **Show (make sure no one is watching)**.
  Continue stays disabled until **I've written it down somewhere that
  isn't this Mac** is ticked. Closing the sheet without Continue is
  `ErrCancelled`. Copy puts the code on the general pasteboard.
- **CheckRecoveryCode** — asks for two randomly chosen words, by
  position (for example word 3 and word 9). Each must be typed in full
  and match (constant-time). Cancel is `ErrCancelled`. A wrong answer is
  `ErrMismatch`.
- **AskRecoveryCode** — a field that accepts the 12 words. Separators,
  numbering and case do not matter. The word list and checksum are left
  to `vaults.Recover`, which also takes each word's first four letters.
- **ShowPairingCode** — a sheet titled **Pairing code** that shows the
  MCP pairing code once, with Copy and Continue. Closing the sheet
  without Continue is `ErrCancelled`. The code is never logged.

- **ReviewHosts** — a panel titled **Review addresses** that lists every
  address a plugin asks for, one per line, in a scrolling read-only
  view, with the list's fingerprint and the plugin's reason labeled as
  its own words. Continue or Cancel; closing is Cancel. The app draws it
  from the engine's data; plugin.wasm cannot draw or change it. One
  Touch ID naming the same fingerprint follows Continue.
- **AskPIN** — a security key's PIN in a secure field (Secure Keyboard
  Entry on while the window is key), with the tries the key has left.
  The PIN stays in this window; it never reaches the web view.

Every window here is drawn in the app's theme from one place in
`prompt.swift` (`Theme`, `ThemeSheet`, `ThemeButton`): the colour tokens
of `ui/src/tokens.css`, the type scale's fonts, a header with the app
icon, fields in the UI's input box, the step view's buttons, and a footer
with the "Drawn by Credential Vault" line. Light or dark follows the theme
picked in Credential Vault (the main window's appearance), or the Mac for
"Match the Mac". A new window built with `ThemeSheet` gets all of it.

Cancel is `prompt.ErrCancelled`. Context cancel closes the panel.

The recovery settings screen (`DSetRecovery.dc.html`) is the Preact
page; these sheets are the native windows that page opens.

## Build and test

```bash
make -C apps/macos/native prompt
go test -race -count=1 ./apps/macos/native/prompt
```

Without make, compile fails with:
`libcvprompt.a missing; run make -C apps/macos/native prompt`.

Automated tests fake the UI. They check zeroing, cancel, request
validation, and recovery-word splitting. They do not open a window.

Every window can be drawn to PNG files without showing it (each window
is built but never put on screen), in light and dark:

```bash
CV_PIN_SNAPSHOT_DIR=/some/dir go test -tags render -count=1 ./apps/macos/native/prompt -run Render
```

Manual tests (owner only) start a private AppKit loop:

```bash
go test -tags manual -count=1 -timeout 3m ./apps/macos/native/prompt -run Manual
```

- `TestManualAskSecret` — type any value and Save
- `TestManualAskSecretCancel` — `LAB TEST: please CANCEL`
- `TestManualShowRecovery` — LAB TEST: press Show, tick the checkbox, Continue
- `TestManualCheckRecovery` — LAB TEST: type the two words asked for from `legal winner thank year wave sausage worth useful legal winner thank yellow`
- `TestManualCheckRecoveryCancel` — LAB TEST: please CANCEL
- `TestManualAskRecovery` — type `0000-0000-0000-0000-0000-0000-0000-0000` or Cancel
- `TestManualShowPairing` — LAB TEST: Copy or Continue
- `TestManualShowPairingCancel` — LAB TEST: please CANCEL

## Decisions

- The engine owns wiping the returned slice after the daemon write.
  This package zeros its own buffers and the AppKit field.
- AskRecoveryCode uses a visible field so the words can be
  read while typing. Secure Keyboard Entry is still on while it has
  focus.
- Panels dispatch to the main thread. The real app must run
  `NSApplication` on that thread.

## Open issues

- If AskSecret runs before the app has started the AppKit run loop,
  the panel cannot appear. The app piece starts that loop.
- Copy leaves the recovery code on the pasteboard until something
  else replaces it.
