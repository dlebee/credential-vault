# Screen containers

Each file here is the state owner for one route (or a small group of related
routes). Presentational markup stays in `../screens.jsx`.

## What lives here

- Errors, busy state and loading for that screen. An `ErrorBox` on the screen
  is dismissable. Leaving the route unmounts the container, so the error does
  not follow the user.
- Bridge calls that belong to that screen (`vault.configure`, `mcp.*`,
  `plugin.update`, recover, and so on).

Global state stays in `../app.jsx`: the vault list, setup state, the bridge
connection, settings needed for appearance and the buddy, the footer approval
indicator, `approval.pending`, and the unlock reminder.

## Build and test

From `ui/`:

```bash
npm ci
npm run check
npm test
npm run build
```

Unit tests mount `App` with `test/fake-bridge.js`. They do not open a window.

## Decisions

- A route that names a vault which is not in the list shows **No such vault**
  and a link to All vaults. The UI never falls back to another vault.
- The footer shows **Waiting for <method>…** (the method requests ask, from
  the core's unlock settings; "authentication" when several are needed) only while a prompting action is
  in flight or `approval.pending` is active. Saving General settings does not.
- `plugin.update` applies the update and asks for approval itself. When the
  update asks for anything new (hosts, tools, a tool from another source,
  daemons, local ports or sockets, files, asking for hosts later), the first
  call changes nothing and answers with it and a `planId`; the screen shows them, and Update sends that `planId`
  back, which applies the release that was shown.
  While it runs, the plugin's box shows its progress, the Update buttons are
  off, and the footer waits only while the prompt is up. **Update** is there
  only when `plugin.checkUpdate` says a newer release is out. Until then
  "Check for updates" asks again at once and says what it found.
- **Update all** (`plugin.updateAll`) shows every update in one list first, and
  then applies that list with one approval.
- Pairing asks for a name, then says the code is in a native window. The
  pairing code never appears in the page.

## Open issues

- Piece A owns the real bridge commands. Until those land, only the fake
  bridge answers `vault.configure`, `mcp.*` and `plugin.update`.
- Shells stay hidden until the bridge has shell commands.
