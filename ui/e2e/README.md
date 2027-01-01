# UI e2e

Playwright tests for the credential-vault UI. Headless WebKit (the engine of
the app's web view) and headless Chromium drive the real engine on fakes
through `cmd/cv-uitest`. Nothing opens a window.

```bash
make ui-test
# or
cd ui/e2e && npm ci && npx playwright install webkit && npx playwright test --list
```

Chromium must match the pinned Playwright version. If it is missing from the Playwright cache, install it with `npx playwright install chromium` (no `--with-deps`, no sudo).

Scenario specs run against `ui/dist`. `smoke.spec.ts` is served from
`fixtures/smoke/` when the test file is the smoke spec.

## How a test runs

`global-setup.ts` builds the harness once and seeds each snapshot:

```bash
go build -tags fakes -o <tmp>/cv-uitest ./cmd/cv-uitest
cv-uitest -seed-to <tmp>/seed-<name> -seed <name>
```

Each test spawns that binary with `-ui <dir> -seed <seed> -from <snapshot>`
(and `-tag` for the run), keeps stdin open as a pipe, waits for
`CV_UITEST_URL=…`, opens that origin, then sends SIGTERM and waits for the
process to exit. The process copies the snapshot into a private temp root
and drops remembered channel ports so parallel restores do not collide.
Global setup also creates a per-run wazero cache directory under the same
temp dir and passes it as `CV_UITEST_WAZERO_CACHE`.

Find elements by role and accessible name, using the text of the approved
screens in `docs/rewrite/screens/`. Do not use CSS classes.

## Seeds

See `cmd/cv-uitest/README.md`. Specs set `test.use({ seed: "…" })`.

## Control API

`helpers/control.ts` talks to `/__test/` on the same origin: script Touch ID,
the native secret prompt, the recovery prompt, advance the fake clock, read
Touch ID reasons, and read a channel address.

## Scenarios

| Spec | Seed | What it does |
| --- | --- | --- |
| `smoke.spec.ts` | empty | Smoke page calls `vault.list` over `/bridge` |
| `create-unlock.spec.ts` | empty | Create a vault; unlock with Touch ID yes, no, timeout |
| `buddy-reminder.spec.ts` | two-vaults | `#/buddy`, advance the clock, Keep open |
| `catalog-add-plugin.spec.ts` | empty | Create `prod`, catalog, add Git with host choices |
| `kubernetes-add-clusters.spec.ts` | all-plugins | Add clusters, group select-all |
| `linode-token.spec.ts` | two-vaults | Secure prompt; token absent from DOM and WebSocket frames |
| `activity.spec.ts` | all-plugins | Activity Network and Audit |
| `rules-block.spec.ts` | all-plugins | Block a rule; unblock waits for Touch ID |
| `lock-channels.spec.ts` | all-plugins | Lock, then dial the kubectl channel |
| `settings-tabs.spec.ts` | two-vaults | General, Vault buddy, Paired apps, Recovery, About |
| `destroy-all.spec.ts` | two-vaults | Destroy all vaults |
| `vault-order.spec.ts` | two-vaults | Order the vaults by dragging, keys and buttons; the top open one serves wrangler |
| `recover.spec.ts` | recovery | Recover with the scripted native prompt |

Each scenario writes key-state screenshots under `out/`. `toHaveScreenshot`
baselines in `__screenshots__/` are left for the owner.

```bash
npm run compare
```

renders each approved `docs/rewrite/screens/<name>.dc.html` at 1280 px in
headless Chromium and writes `out/compare.html` with the approved screen
and the UI screenshot side by side.

## Decisions

- Viewport 1280×800, `headless: true` on every project.
- One cv-uitest process per test, so seeds never leak.
- Playwright workers are 4, or the CPU count minus 2, at most 6. Retries stay 0.
- `screens.spec.ts` writes a screenshot named after every approved
  `docs/rewrite/screens/*.dc.html` file so `npm run compare` can pair them.
- Smoke uses `fixtures/smoke`. Scenario specs use `ui/dist`.
- Screenshots go to `out/` for now. `out/` is gitignored.
- `@playwright/test` is pinned to 1.66.1.

## Open issues

- Approved screens load `./support.js`, which is not in
  `docs/rewrite/screens/`. Compare still opens the HTML files.
- Create-vault has no approved screen in the Docker-style set. The spec
  uses **+ New vault** and **Unlock with Touch ID** from `DVaults`.
- There is no approved buddy overlay screen in the Docker-style set. The
  spec uses `#/buddy` and the Keep open / reminder text from `DSetBuddy`.
