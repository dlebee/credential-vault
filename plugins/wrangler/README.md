# Wrangler plugin

First-party plugin. Signs in to Cloudflare the way `wrangler login` does, keeps the login in the vault, and lets the `wrangler` on your computer use it. wrangler itself is not in the vault: a deploy needs your project's folder, and each project brings its own wrangler, which you update as usual (`npm i -D wrangler@latest`).

## Layout

```
plugins/wrangler/
├── cvplugin.yaml
├── Makefile
├── wasm/        plugin.wasm (Go, wasip1, Extism ABI)
├── cli/         daemon
└── dist/        release folder, gitignored
```

## Sign-in

**Sign in to Cloudflare** is `wrangler login --device` done by the vault: the daemon asks Cloudflare for a code, and you approve it on `dash.cloudflare.com`, in your own browser or in the throwaway one. It uses wrangler's own client id and permissions (4.177.0), so Cloudflare shows it as Wrangler.

The access and refresh tokens stay in `CV_DATA_DIR/login` (0600) on the vault's disk, never in a view, a log or an audit field. The daemon renews the access token when it ends soon. **Sign out** removes them and ends the sign-in at Cloudflare, as `wrangler logout` does. When Cloudflare cannot be reached then, only the vault's copy is removed.

The plugin reaches `api.cloudflare.com` and `dash.cloudflare.com`, nothing else.

## wrangler on the computer

**Use this sign-in for wrangler in Terminal** (off by default, asks for approval) sets two environment variables for new terminals:

| Variable | Holds |
|---|---|
| `CLOUDFLARE_API_BASE_URL` | the app's address, `http://127.0.0.1:<port>/client/v4` |
| `CLOUDFLARE_API_TOKEN` | a placeholder, `cv-vault-…` |

They reach every wrangler: `npx wrangler`, `npm run deploy`, a global one.

Each vault has its own switch, and off in one changes nothing in another. The address is the app's (`core/engine/wranglerhookup.go`). It passes each request on to the `api` channel of one vault: the top one in **All vaults** that is open and on. So a terminal that is already open follows when that vault locks or the order changes. The app reads and adds nothing on the way; the vault decides.

- macOS: a marked line in `~/.zshrc` reads `<root>/wrangler/env.sh` (0600). A terminal that already has a Cloudflare token or key of your own keeps it. If you set a token later in a terminal that has the vault's address (`export`, direnv, or in front of one command), wrangler sends it to that address too: unset `CLOUDFLARE_API_BASE_URL` there first.
- Windows: the two are your own environment variables. If you already have a `CLOUDFLARE_API_TOKEN` there, the switch refuses.

Signing out, removing the plugin and removing the vault switch this vault off. Off in the last vault takes the two settings out again.

The placeholder works only while the switch is on for this vault. The plugin tells the daemon so (`macSwitch`) at each unlock, whenever the tab is read and at each change; until then the daemon takes no placeholder. A request waits up to 10 seconds for the word, which covers the moment after an unlock. The state is kept next to the control socket (`cli/switch.go`), in memory, so a daemon that is started again while the vault is open knows it, and a lock forgets it.

The app makes the placeholder when the first vault is switched on, and gives the same one to each vault that is on. It stays the same over locks and app restarts, so open terminals go on working, and it ends with the last vault. A vault forgets it when it is switched off or signed out, and then refuses it: a copy of an earlier one never works again. After switching the last vault off and on, open a new terminal. If the switch is on and the vault has no placeholder left (the plugin's data in the vault was cleared), the next look at its tab gives it again.

An app before 0.19 (Windows: 0.6) has one switch, on for one vault at a time, and the settings name that vault's channel. After the app's update the switch stays on for that vault; the tab of an older plugin asks you to update the plugin before you switch another one on. This plugin works with both: with an older app each vault makes its own placeholder (`macSetup`), and switching on moves the one switch here.

What the proxy (`cli/apiproxy.go`) does with a request:

| Request | Answer |
|---|---|
| with this vault's placeholder | gets the vault's access token and goes to `api.cloudflare.com` |
| `/user/tokens/verify` with the placeholder | answered here: wrangler asks it about any token, and Cloudflare knows only API tokens there |
| with another token | sent on unchanged: uploads of files use a short-lived token of their own |
| with no token, an old placeholder, or outside `/client/v4/` | refused |
| with a placeholder while the switch is off for this vault | 403 that says so, before the token is read |
| with a method wrangler does not use (`TRACE`, `CONNECT`, `OPTIONS`, ...) | 405 before the token is read; `GET`, `HEAD`, `POST`, `PUT`, `PATCH` and `DELETE` go on |
| signed out, or the vault is locked | an error that names the vault, in the form wrangler shows |

Cookies and `X-Auth-*` headers are dropped.

An answer that holds the vault's token does not reach the computer: in any header, including an early (1xx) answer's, which is left out. Bodies are read too: the proxy drops the caller's `Accept-Encoding`, the vault's transport asks for gzip and undoes it, and every body that is not an upgraded connection is searched as it passes. Characters at the end of what has arrived that a token could be made of (letters, digits and `-._~+/=`, up to a token's length) wait for the next ones; everything else goes on at once, so logs and downloads stream line by line as before. An answer that breaks off on the way ends without what was waiting. A small text or JSON answer (at most 64 KiB, of a known length) that holds the token is refused whole with 502; in any other body the answer breaks off before the token (the connection is cut, so the client sees a failed transfer). A trailer that holds it is dropped. A small text answer in a compression other than gzip is refused with 502, since it cannot be read. Answers that were gzip upstream arrive plain, without `Content-Length`. Requests that carried another token keep their own `Accept-Encoding`, and their answers are not read.

Limits:

- Before the first unlock after the app started, wrangler only says that the fetch failed. Unlock a vault.
- The variables win over a `CLOUDFLARE_API_TOKEN` in a project's `.env`. Other programs that read `CLOUDFLARE_API_TOKEN` (Terraform) get the placeholder, which Cloudflare refuses.
- `wrangler r2 sql query` sends the token to another host, so it fails with the placeholder.
- `wrangler login` and `wrangler logout` are not used while the switch is on, and `wrangler whoami` says "User API Token".
- Any program running as you can use the address while the vault is open, as with git, kubectl, gh and az.

## Daemon protocol (control)

Newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | `{signedIn, busy, email, accounts, error, signIn}`, where `signIn` has the code, its page and times, or how the last sign-in failed; asks Cloudflare at most every 5 minutes |
| `refresh` | `{started}`, then a `refreshDone` notification |
| `signIn` | status with the code; a `signInDone` notification follows when it ends |
| `cancel` | status |
| `signOut` | status |
| `macSetup` | `{token}`, a new placeholder; the earlier one ends. For an app before 0.19 |
| `macHeld` | `{token}`, the placeholder the vault has, or empty |
| `macSwitch` | params `{on, token}`: whether the switch is on for this vault, and the app's placeholder. Off ends the one the vault has |
| `uninstall` | `{signedOut}` |

## Tests

```
cd plugins/wrangler
go test -race -tags fakes ./...
```

`CV_WRANGLER=<path to a wrangler>` also runs the real wrangler: here against the fake Cloudflare (`whoami`, and a deploy with a file), and in `itest/vm` `TestHostWranglerThroughVault` through a real vault. No Cloudflare account is used.
