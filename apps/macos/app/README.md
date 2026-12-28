# macOS app

One process: the Go core in a Wails v3 app. The Preact UI loads in Wails'
windows (WKWebView) from `wails://localhost/`. There is no local HTTP server and no listening
port for the UI (lab e22).

The helper socket is `~/.cv/run/app.sock`. The Claude Desktop extension
reads the helper path from `~/.cv/run/helper`.

## Build and test

Build the native Swift libraries first, then run the headless tests
(no window, no Touch ID):

```bash
make -C apps/macos/native
go vet ./apps/macos/app/...
go test -race -count=1 ./apps/macos/app/...
go test -race -count=1 -tags fakes ./apps/macos/app/...
```

The default `go test` run covers the scheme handler, JavaScript string
escaping, the socket handler with a stub engine, a real `ssh-agent` in a
temporary directory, the instance lock, lock-on-sleep decisions, the
URL scheme filter, the menu bar model, start-at-login sync against a
fake login item, and reminder-message detection.

`-tags fakes` adds handler tests against a real `core/engine` on fakes
(create a vault, status, MCP initialize). Those tests do not boot a window.

The owner opens the app by hand. The test binary is not inside the
bundle, so set absolute paths:

```bash
CV_MANUAL_APP=1 \
CV_UI_DIR=<absolute path to ui/dist> \
CV_IMAGES=<absolute path to apps/macos/images/out> \
go test -tags manual -count=1 -timeout 0 ./apps/macos/app -run TestManualOpenApp
```

Or open the built bundle:

```bash
open "apps/macos/packaging/out/Credential Vault.app"
```

That test is never run by the automated suite. Quit from the menu bar.
Do not run it if the installed old app is using `~/.cv` and you need that
data; this rewrite uses the same root.

Packaging (builds and ad hoc signs, never launches):

```bash
make -C apps/macos/packaging app
```

## What it wires

- `engine.New` with `apps/macos/native` biometric, sealer, and prompt,
  `apps/macos/vz`, real `releases.GitHub` and `toolsrc.Resolver`, root
  `~/.cv`, images from `Contents/Resources/images`. `MaxUnlock` and
  `ReminderLead` come from the general and buddy settings. A buddy
  `remindBefore` of `off` is applied with `SetUnlockLimits` after `New`,
  because `vaults.Open` treats a zero lead as the 2 minute default.
- `mcp.OpenPairings` and `bridge.New` with a file settings store under
  `~/.cv`, the pairings, and the native prompt.
- Page messages: Wails' `RawMessageHandler` is the only way in, and only
  for main-frame messages from `wails://localhost`. JSON goes to
  `bridge.Receive`; the rest must be one of the window commands in
  `wincmd.go`. Messages are numbered by the page and put back in order
  (`inorder.go`), since Wails handles each on its own goroutine.
  App-to-UI messages use `ExecJS("window.cvReceive(...)")` with a JSON
  string literal.
- Wails' own runtime is shut: no services or bindings, a transport that
  does nothing, and our page handler in front of Wails' asset server, so
  `/wails/*` is not served.
- `webview_darwin.m` holds what Wails has no option for: blocked
  navigation, web data kept in memory only, the title bar, the buddy's
  place, the menu bar item, start at login and the locked-screen notice.
  The app does not start if those web view rules cannot be added.
- Release builds use `-tags production`, which leaves out Wails'
  web inspection. `packaging/check-nodevtools.sh` checks the binary.
- Scheme handler serves files inside the bundled UI directory. Every
  response carries
  `Content-Security-Policy: default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'none'`.
  After joining the request path, the handler resolves the result with
  `filepath.EvalSymlinks` and refuses anything that lands outside the
  resolved UI directory.
- Main window loads `wails://localhost/`. The buddy panel loads
  `wails://localhost/#/buddy`.
- Menu bar item: SF Symbol `lock.fill` / `lock.open.fill`, soonest
  remaining time as `m:ss` when a vault is open, a count line, one
  enabled row per vault with Unlock or Lock, Open, Show vault buddy,
  Settings…, Lock all, Quit. Show vault buddy is there once setup is done,
  a vault exists and the buddy's Show setting is not Never; it shows the
  panel even when no vault is open. Hidden when `general.menuBar` is off.
  Refreshed every 2 s.
- Main menu: app (About, Settings… ⌘,, Hide, Quit ⌘Q), Edit (Undo, Redo,
  Cut, Copy, Paste, Select All), Window (Minimize, Close ⌘W, Bring All
  to Front). Settings… sets the main window hash to `#/DSettings`.
- Dock reopen (`applicationShouldHandleReopen:hasVisibleWindows:`)
  brings the main window forward.
- Navigation stays on `wails://localhost` and `about:blank`. A user-activated `http`
  or `https` link, and `target=_blank`, open in the default browser.
  Other schemes are cancelled.
- `<input type=file>` uses `NSOpenPanel` (files only; multiple selection
  follows the page).
- Lock on sleep: `NSWorkspaceWillSleepNotification`,
  `NSWorkspaceScreensDidSleepNotification`, and
  `com.apple.screenIsLocked` lock every vault when
  `general.lockOnSleep` is true (same path as Lock all).
- Start at login: `SMAppService.mainApp` follows `general.startAtLogin`
  at start and when that setting changes. Errors are logged, never fatal.
- A `vault.reminder` push brings the buddy panel forward (`orderFront`)
  even if it was closed by hand, when setup is done and a vault exists.
- `appsock.Listen` at `~/.cv/run/app.sock`. MCP runs `core/mcp` on the
  stream with the pairing token. `SSHAgentFor` asks each open vault's
  git ssh channel (`<root>/sockets/<vault>/git/ssh.sock`) for identities
  and returns the socket that holds the key. Status comes from the engine.
- Single instance: exclusive flock on `~/.cv/run/app.lock`.
- Quit and SIGTERM lock every vault, close the bridge and socket, and
  stop VMs through `engine.Close`.

## Manual checks (owner only)

Do these yourself. The automated suite never launches the app, never
shows Touch ID, and never opens a panel.

1. Sleep or lock the screen with a vault open and **Lock every vault
   when the Mac sleeps** on: every vault locks. Turn the setting off
   and repeat: vaults stay open.
2. Azure or GitHub device-code **Open sign-in page** (`target=_blank`
   `https` link) opens the default browser. A `javascript:` or `file:`
   URL does nothing.
3. Kubernetes **Import kubeconfig** opens a file picker; choosing a
   file fills the input.
4. ⌘C / ⌘V / ⌘X / ⌘A / ⌘Z work in web-view text fields. ⌘, opens
   General settings. ⌘Q quits. ⌘W closes the key window.
5. Click the Dock icon with the main window closed: the main window
   comes forward.
6. Menu bar: locked shows `lock.fill`; an open vault shows
   `lock.open.fill` and the soonest `m:ss`. Unlock asks Touch ID.
   Lock locks that vault. **Show / Hide** menu bar icon takes effect
   within 2 s.
7. Right-click the buddy: nothing happens, and it stays. With the
   buddy's Show setting on "Only while a vault is open" and every vault
   locked, the buddy is hidden: **Show vault buddy** in the menu bar
   item's menu brings it back, and so does a reminder (setup done, at
   least one vault).
8. Start at login: see the note below.

## Start at login

`SMAppService.mainApp` register and unregister follow
`general.startAtLogin`. The call needs the app in `/Applications` and a
signed build (Developer ID, or at least a stable signature) for the
login item to stick. An ad hoc build run from the packaging `out/`
folder, or from a `go test` binary, typically logs an error and leaves
the setting unsaved in System Settings. That error is never fatal.

## Decisions

- The UI talks with `postMessage` and `window.cvReceive`, matching
  `ui/src/bridge.js`. Lab e22 used a reply handler; this app does not,
  because the UI does not wait on the WebKit reply.
- `'self'` in the CSP is the `wails://localhost` origin. The policy string is the
  one the brief names.
- Scheme serving is pure Go so path, traversal, MIME, CSP, and symlink
  tests do not need a window.
- `core/engine` does not implement `mcp.Engine`. `MCPEngine` is the
  adapter, same shape as `itest/mcpengine.go`. `MCPEngine` emits
  `approval.pending` with the vault, the paired app name from the
  pairing record, and the reason only once the engine has taken the
  request as the vault's unlock (`UnlockForApp`'s `accepted`), never
  before calling the engine, so a request that is turned away shows
  no banner. It emits `approval.done` when Touch ID returns, before
  the VM starts.
  The app name is never parsed from the reason. An already-open vault
  does not emit those events, unless the app asks to extend it.
- The git ssh socket path follows `core/channels`: unix sockets live at
  `<root>/sockets/<vault>/<plugin>/<channel>.sock`.
- The old SwiftUI app had a dock icon. This app keeps
  `NSApplicationActivationPolicyRegular` and a dock icon, plus the menu
  bar item.
- `releases.GitHub` refuses a repository with no pinned id. The pin for
  `dlebee/credential-vault` is an open issue (see below). Folder installs
  still work when the development setting is on.
- Objective-C is compiled by cgo with ARC. No Xcode project, no SwiftUI.
- Outside a bundle, `CV_UI_DIR` and `CV_IMAGES` supply the UI and image
  directories. Both must be absolute paths.
- Lock-on-sleep, the URL filter, the menu model, login-item sync, and
  reminder detection are Go functions with unit tests. AppKit,
  `NSOpenPanel`, `SMAppService`, and the status item sit behind small
  Go-callable C functions.
- The engine does not export its clock. The real engine uses
  `vaults.WallClock` (`time.Now()`); the menu remaining time uses the
  same wall clock.
- The bridge already consumes `engine.Events()`. A reminder is detected
  from the `vault.reminder` message the bridge sends on the transport,
  so the UI still receives the event.
- Unlock and Lock from the menu bar run off the main thread. Unlock
  uses `engine.Unlock` with reason `unlock <name>`, so Touch ID is the
  usual engine prompt.
- `general.startAtLogin` and `general.menuBar` are re-read on the same
  2 s timer as the menu.

## Open issues

- GitHub repository id pin for catalog installs from GitHub.
- MCP pairing UI commands are on the bridge (`mcp.*`). The pairing
  code is shown only in the native prompt sheet.
- Buddy visibility follows settings on a two-second poll. A reminder
  still forces the panel forward.
- Image filenames (`Image`, `initramfs.gz`) must match what
  `apps/macos/vz` and `apps/macos/images` publish.
- The ad hoc signed app launches with only the virtualization
  entitlement. The sealer stores a CryptoKit blob in a file and needs
  no keychain access group.
- Start at login does not stick for an ad hoc build outside
  `/Applications`.
