The logo, live: a lock that shows whether a vault is open and how much of its time is left.

It belongs to our app, not to plugins. It stands beside a vault's name everywhere: the sidebar, All vaults, the vault's own page, the unlock card, the reminders, the buddy and the menu bar.

## What it shows

| State | Lock | Colour |
|---|---|---|
| Locked | shut and empty | `ink-muted` |
| Open, over 60% of its window left | open, water at the level of the time left | `accent` |
| 60 to 40% left | same | `mid` |
| 40 to 20% left | same | `low` |
| Last 20% | same | `danger` |
| Asking for approval | shut, rings going out | `ink-muted`, rings in `low` |
| Working | a light goes round the edge | the state's own colour |

- The colour follows the share of the vault's own window, so a one minute window shows all four.
- Words and times beside a lock, and the edge of its reminder, take the same colour.
- In the top bar, the lock is for the open vault that locks first. With none open it is shut.

## How it moves

- **Opens:** the loop lifts and swings, and the water rises.
- **Shuts:** the loop snaps down and the body gives a little.
- **Refused:** it shakes its head in `danger`, only for a request you made yourself.
- **Appears:** the V and C are cut out of a solid disc, once, when the app or a page starts.

## Rules

- It follows the app's real state and nothing waits for it. Never draw it open for a locked vault, or shut for an open one.
- Always put the word beside it: "locked", "8:58 left", "locks in 0:28". Colour and level are never the only signal.
- Sizes in use: 18 (menu bar), 26, 30, 34, 40, 44 and 112 px. Not under 18 px.
- Leave room above it: the open loop rises about an eighth of its size.
- Under Reduce Motion it stands still. State, level and colour still change.
- The menu bar draws it in one ink, so there the level alone shows the time.
