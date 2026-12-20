A small window that floats above your other apps and shows each vault's unlock timer, so a vault never locks on you by surprise.

It belongs to our app, not to plugins: no plugin can draw it or change it.

## The card (the buddy)

280 px wide, floating above other apps. Its header has the app icon beside **Vaults** and **Lock all**; below, every vault with its ring and state (open with time left, locks soon, locked) and one action each: **Lock**, **Keep open** or **Unlock**.

- **Double-click the header** (the icon or "Vaults") to open the Credential Vault window, to add plugins, change rules or settings.
- Drag it by the header to any corner; it remembers where.

## Other forms

- **Bubble** (64 px, optional): the card minimized. The closest-to-locking open vault, its time left as a ring and as `m:ss`. Mint while there's time, amber in the last 2 minutes, a plain ring and "Locked" when every vault is locked. Click to expand to the card.
- **Reminder**: appears by itself 2 minutes before an open vault locks, says what stops working, and offers **Keep open 15 min** (asks for Touch ID) or **Let it lock**. It never keeps a vault open without Touch ID.

## Rules

- Times are `m:ss` in `code` (JetBrains Mono) so the digits don't jump.
- Colour is never the only signal: the ring, the word ("open", "locks in", "locked") and the time all change together.
- It shows vault names and times only. Never accounts, hosts or anything from inside a vault.
- Under Reduce Motion the ring updates once a second without animating; nothing pulses.
- Hide it from the menu bar item or Settings; the reminder still comes as a notification.

## Events

None to plugins. Its buttons are our app's own actions: lock, unlock and keep open, each through Touch ID where needed.
