Credential Vault keeps cloud, cluster and git credentials inside a locked vault on your Mac. The design says one thing first: **what is open, and what is locked.** Charcoal is the vault; mint green is what's open, ready and safe.

## Voice

- Say what happens, in plain English, in sentence case: "Unlock the vault to use kubectl", not "Authentication required".
- Talk to the person as "you"; the app is "our app" only in docs.
- Name the thing exactly: the vault's name, the cluster, the host. "Kubernetes wants vault prod to reach aks-prod-dns-1a2b.hcp.eastus.azmk8s.io."
- No exclamation marks, no emoji, no jargon a person doesn't need ("vsock", "WASM") outside developer docs.
- Buttons say the action: "Add clusters…", "Add with Touch ID", "Remove". An ellipsis means more choices follow.

## Colour

- The app is dark first: `bg` behind everything, content on `surface`, raised parts on `surface-raised`. Light theme mirrors it.
- `accent` (mint) marks what is open or ready and the one primary action: a selected row, the ready status, the green button. Use it sparingly; one primary button per screen.
- Text is `ink` or `ink-muted`; never put text in `green-300` or `green-600` on light grounds.
- Status always carries a word and a glyph, never colour alone: ready is a green disc and "Ready", warning an amber triangle and "Needs attention", error a red square and "Problem".
- `green-300`, `green-400`, `green-600`, `charcoal-700` and `charcoal-900` are the logo's colours, for brand blocks and the cover, not for controls.
- The terminal and logs stay dark in both themes (`terminal-bg`, `terminal-ink`).

## Type

- Space Grotesk (`display`, `title`, `heading`, `subheading`) for titles only.
- Inter (`body`, `body-strong`, `small`, `label`) for everything people read and click.
- JetBrains Mono (`code`, `code-large`) for anything a person might copy: commands, paths, hosts, versions and sign-in codes.
- Labels and table headers are `label`, in sentence case, never in capitals.

## Space and shape

- Spacing steps `space-1` to `space-7` (4 to 48 px). Cards and sections pad `space-4`; items in a stack sit `space-3` apart; sections `space-5`.
- Corners: `radius-sm` for controls, `radius-md` for cards, sections, tables and status lines, `radius-lg` for windows and sheets, `radius-pill` for badges and bars.
- Edges are hairlines (`line`), not shadows. Only things floating above the window (sheets, menus) take `shadow-1`.
- Controls have a 2 px `focus` ring with a 2 px gap.

## Components

Plugins never ship UI code. They return a tree of the 24 components in this system and our app draws it, so every plugin tab looks and behaves the same. Every tab starts with one `status` line. Plugin buttons are always the plain style; the filled green button belongs to our app (form submit, Touch ID approvals). There are no toggles or checkboxes: on/off choices are a `select`, and picking several rows is done by clicking them.

## The logo and the lock

The logo is a round padlock with a V and a C cut out of it. The same drawing is alive in the app: a vault's lock is shut and empty while locked, and open and filled to the time left while open. See `Lock` for its states and moves, and the Logos assets for the files, still and animated.

- Its colour follows the share of the window left: `accent` over 60%, `mid` to 40%, `low` to 20%, then `danger`. The words beside it match.
- Use `assets/Logos/logo.svg` on dark grounds and `logo-charcoal.svg` on light or green ones. The app icon is for the Dock and installers.

## The vault buddy

A slim column that floats above other apps, with one lock per vault and its name and time below. Before a vault locks, a bubble offers to keep it open. It is our app's, never a plugin's. See `VaultBuddy`.

## Iconography

There's no icon set yet. Status uses three shapes (disc, triangle, square); everything else is a word or the lock. The lock means a vault or the app itself; don't use it for anything else.

## Motion

Only the lock moves, and only to show something real: a vault opens, runs down, shuts, asks, is refused, or the app is working. Moves take under a second, and nothing waits for them. Everything else changes at once. Under Reduce Motion nothing moves.
