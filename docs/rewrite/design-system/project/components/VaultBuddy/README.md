A slim column that floats above your other apps and shows each vault's lock and its time left, so a vault never locks on you by surprise.

It belongs to our app, not to plugins: no plugin can draw it or change it.

## The column

68 px wide. Each vault is one 40 px `Lock`, with its name and its time (or "locked") below. On top, a box with an arrow going out opens the Credential Vault window. At the bottom, a key button locks every vault. A full-width line sets each apart from the vaults.

- **Press a lock** to lock or unlock that vault.
- **Press the arrow**, or double-click a name, to open the Credential Vault window.
- Drag it to any corner; it remembers where.
- There is no logo on top: every lock already is the logo.

## Bubbles

- **Locks soon**: in the last 20% of the window, or the last 30 seconds if that is longer, a bubble beside the vault offers **Keep open**, and a + sits on its lock. The bubble's edge and time take the lock's colour. The × lets it lock.
- **Asks**: while an app asks to unlock a vault, that lock sends out rings, and a bubble says which app asks, and why.

## Rules

- Times are `m:ss` in JetBrains Mono so the digits don't jump.
- Colour is never the only signal: the lock, its level, the word and the time all change together.
- It shows vault names and times only. Never accounts, hosts or anything from inside a vault.
- Under Reduce Motion the locks stand still and the time still counts.
- "No vaults yet" is for when there are none; with all of them locked and only open ones shown, it says "None open".
- Keeping a vault open always asks for approval.

## Events

None to plugins. Its buttons are our app's own actions: lock, unlock and keep open.
