# ui

Preact UI for credential-vault. The macOS app shows `dist/` in Wails windows (WKWebView, `wails://localhost`). The page talks to the engine only through the bridge protocol `cv.ui.v1`.

## Build and test

```bash
cd ui
npm ci
npm run check
npm test
npm run build
```

`npm run check` fails if source uses `dangerouslySetInnerHTML`, `innerHTML`, `eval`, `new Function`, remote URLs, or inline scripts, styles, or handlers in HTML.

`npm run build` writes `dist/index.html`, `dist/app.js`, `dist/app.css`, and `dist/assets/`. `dist/` is a build output.

Unit tests use vitest and happy-dom. They do not open a browser. Playwright scenarios live in `ui/e2e/` and run with `make ui-test`.

## Routes

Hash routes are named after the approved screen files in `docs/rewrite/screens/`.

| Route | Screen |
| --- | --- |
| `#/DVaults` | All vaults |
| `#/DVault/<vault>` | Vault Plugins tab (the vault's first installed plugin) |
| `#/DVault/<vault>/<plugin>` | That plugin's screen |
| `#/DP_azure/<vault>` | Azure CLI plugin |
| `#/DP_gh/<vault>` | GitHub CLI plugin |
| `#/DP_git/<vault>` | Git plugin, Hosts |
| `#/DP_git_keys/<vault>` | Git plugin, Signing keys |
| `#/DP_git_setup/<vault>` | Git plugin, Setup |
| `#/DP_do/<vault>` | DigitalOcean plugin |
| `#/DP_linode/<vault>` | Linode plugin |
| `#/DK8sAdd/<vault>` | Kubernetes Add clusters |
| `#/DSecret/<vault>` | Waiting for the native secure prompt |
| `#/DShells/<vault>` | Shells |
| `#/DActivity/<vault>` | Activity, Network |
| `#/DAudit/<vault>` | Activity, Audit |
| `#/DRules/<vault>` | Rules |
| `#/DVaultSettings/<vault>` | Vault settings |
| `#/DCatalog` | Plugin catalog |
| `#/DInstall/<plugin>` | Add a plugin to a vault |
| `#/DSettings` | General settings |
| `#/DSetBuddy` | Vault buddy settings |
| `#/DSetPaired` | Paired apps and the MCP switch |
| `#/DSetIntegrations` | Integrations: 1Password (not in the Windows app) |
| `#/DSetRecovery` | Recovery and Destroy all vaults |
| `#/DSetAbout` | About |
| `#/buddy` | Vault buddy window |

A locked vault shows the unlock card. Unlock, install, unblock, and similar commands show **Waiting for Touch ID**.

## Bridge client

`src/bridge.js` exports `createBridge()`, with `call(cmd, args)` and `on(event, fn)`.

Two transports, chosen at start:

- The app: Wails raw messages (`src/shell.js`) for UI to app, and `window.cvReceive(json)` for app to UI.
- Tests only: a WebSocket to `ws://<page host>/bridge` when the page is served over `http` from `127.0.0.1` or `localhost` (`core/bridge/wstest`).

The same JSON envelopes go both ways: `{id, cmd, args}`, `{id, ok, result|error}`, `{event, data}`. Commands time out after 30 seconds, or 120 seconds for Touch ID commands. If the bridge is gone, the UI shows **The bridge is gone**.

Plugin trees from `plugin.view` and `plugin.event` are validated in `src/validate.js` before drawing. Unknown components or props show an error box. Plugin text is always text.

## Engine clock

Time left on an open vault (`12:40 left`, `locks in 1:58`) is computed from the engine clock, not from the Mac's clock. Push events (`vault.changed`, `plugin.view`, `activity.tick`) carry `time`, the engine's current instant. `src/format.js` stores the offset between that instant and `Date.now()`, and remaining time is `openUntil` minus `Date.now()` plus that offset.

The engine clock is injectable. UI tests freeze it at `2026-12-18T15:00:00Z` and advance it with `/__test/clock`. The Mac clock is whatever the machine has. If the sidebar used `Date.now()` alone, a vault unlocked for 15 minutes on the fake clock would already show `0:00 left` (or a nonsense remainder) as soon as the page loaded.

## CSP

The page is served with:

```
default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self' ws://127.0.0.1:*
```

No CDN, no remote fonts or images, no inline scripts or styles. Colours and type come from `src/tokens.css` (copied from the design system). Font stacks use the token fallbacks.

## Decisions

- Stack is pinned: Preact 11.3.0, esbuild 0.28.2, vitest 4.1.12, happy-dom 21.0.4. xterm.js is not included because the Shells tab has no bridge commands yet.
- The version badge is the build-time constant `2.0.0` in `src/version.js`.
- The ⌘K search field is drawn and disabled, matching the screens README.
- The secure token prompt is native. The web UI never draws a token field. A plugin `field` of kind `secret` shows **Waiting for the secure prompt**.
- Recovery codes are never shown or typed here. Setup, `vault.newRecoveryCode`, and `vault.recover` use native windows. While a setup sheet is up, the page says **Continue in the window that opened.**
- The first paint is a loading state until `vault.list` answers, so the sidebar does not flash. When `vault.list` says `setup:false`, the main window shows the four-step setup flow with no sidebar and no New vault button. After setup, an empty vault list offers **Create your first vault**.
- Kubernetes Add clusters is drawn from the plugin tree (`plugin.event` click `add-clusters`). Grouped `pick` shows each group label.
- Plugin component set and validator are ported from the lab component set and adapted to the design-system classes.
- Bridge objects may use JSON names or Go exported names (`name` / `Name`). The UI accepts both.
- The fake bridge in `test/fake-bridge.js` answers with example vaults `prod`, `git`, and `research`.

## Open issues

- Shell commands are missing from `core/bridge`. The Shells tab shows the empty state: **No shells are open. Shell commands are not available yet.**
- `approval.pending` is not emitted by `core/bridge`. The UI listens for it and also shows the waiting state while a Touch ID command is in flight.
- `plugin.update` is an engine method the UI needs. The Update button is drawn and disabled.
- `rules.setVariable` is missing. **Edit value** on a variable rule opens vault settings.
- MCP pair, unpair, and the pairing code are not bridge commands. **Pair an app…** and **Unpair…** are drawn and do not call the bridge.
- There is no bridge command to change a vault's unlock time, memory, or CPUs. Those vault-settings selects are display only.
- `plugin.installed` returns installer records without JSON tags, so the wire uses `ID`, `Name`, `Version`. `activity.audit` entries likewise use `Time`, `Plugin`, `Kind`, `Fields`.
- The recovery seed still lists vaults. The bridge has no "recovery needed" flag, so the home page does not show recovery copy until Settings → Recovery.
