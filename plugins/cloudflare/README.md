# Cloudflare plugin

First-party plugin. Keeps a Cloudflare API token in the vault and lets the `wrangler` on your computer use it. wrangler itself is not in the vault: a deploy needs your project's folder, and each project brings its own wrangler, which you update as usual (`npm i -D wrangler@latest`).

## Layout

```
plugins/cloudflare/
├── cvplugin.yaml
├── Makefile
├── wasm/        plugin.wasm (Go, wasip1, Extism ABI)
├── cli/         daemon
└── dist/        release folder, gitignored
```

## Sign-in

An API token, a user's or an account's, typed in the app's own prompt. The daemon checks it with Cloudflare, then keeps it in `CV_DATA_DIR/token` (0600) on the vault's disk. It is never in a view, a log or an audit field. **Create one in a throwaway browser** does it without your own browser: sign in there, create the token, paste it in the bar and send it to the vault. It opens Cloudflare's page for a new token with the permissions of its "Edit Cloudflare Workers" template filled in, as far as that page's address can name them: Workers scripts, KV, routes and R2, and reading the account's settings. Add D1, Pages, Workers Tail and others there if you use them.

## wrangler on the computer

**Use this sign-in for wrangler in Terminal** (off by default, asks for approval) sets two environment variables for new terminals:

| Variable | Holds |
|---|---|
| `CLOUDFLARE_API_BASE_URL` | the vault's `api` channel, `http://127.0.0.1:<port>/client/v4` |
| `CLOUDFLARE_API_TOKEN` | a placeholder, `cv-vault-…` |

They reach every wrangler: `npx wrangler`, `npm run deploy`, a global one. An address names one vault, so the switch is on for one vault at a time.

- macOS: a marked line in `~/.zshrc` reads `<root>/wrangler/env.sh` (0600). A terminal that already has a Cloudflare token or key of your own keeps it.
- Windows: the two are your own environment variables. If you already have a `CLOUDFLARE_API_TOKEN` there, the switch refuses.

Off, removing the plugin or removing the vault takes them out again (`core/engine/wranglerhookup.go`).

What the proxy (`cli/apiproxy.go`) does with a request:

| Request | Answer |
|---|---|
| with this vault's placeholder | gets the vault's token and goes to `api.cloudflare.com` |
| with another token | sent on unchanged: uploads of files use a short-lived token of their own |
| with no token, an old placeholder, or outside `/client/v4/` | refused |
| signed out, or the vault is locked | an error that names the vault, in the form wrangler shows |

Cookies and `X-Auth-*` headers are dropped.

Limits:

- A vault that was not opened since the app started has no address yet, so wrangler only says that the fetch failed. Unlock the vault.
- The variables win over a `CLOUDFLARE_API_TOKEN` in a project's `.env`. Other programs that read `CLOUDFLARE_API_TOKEN` (Terraform) get the placeholder, which Cloudflare refuses.
- `wrangler r2 sql query` sends the token to another host, so it fails with the placeholder.
- `wrangler login` is not used while the switch is on.
- Any program running as you can use the address while the vault is open, as with git, kubectl, gh and az.

## Daemon protocol (control)

Newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Result |
|---|---|
| `status` | `{signedIn, busy, accounts, expires, error, signInError}`; asks Cloudflare at most every 5 minutes |
| `refresh` | `{started}`, then a `refreshDone` notification |
| `signOut` | status |
| `macSetup` | `{token}`, the placeholder |
| `uninstall` | `{signedOut}` |

The `secret` channel takes a 4-byte big-endian length and the token, and a `signInDone` notification follows.

## Tests

```
cd plugins/cloudflare
go test -race -tags fakes ./...
```

`CV_WRANGLER=<path to a wrangler>` also runs the real wrangler: here against the fake Cloudflare (`whoami`, and a deploy with a file), and in `itest/vm` `TestHostWranglerThroughVault` through a real vault. No Cloudflare account is used.
