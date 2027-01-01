# GitHub CLI plugin

First-party plugin. `gh` runs inside the vault. The GitHub token stays in gh's config on the vault disk. `plugin.wasm` draws the tab. The `cli` daemon runs gh, drives the device flow, answers JSON-RPC on control, and serves `token` only on the in-vault socket named by `CV_GH_TOKEN_SOCKET`.

## Layout

```
plugins/github-cli/
├── cvplugin.yaml
├── Makefile
├── wasm/           plugin.wasm (Go, wasip1, Extism ABI)
├── cli/            daemon
├── standin/        fake gh for tests
└── dist/           release folder, gitignored
```

The module is `github.com/dlebee/credential-vault/plugins/github-cli` with a replace to `../..`. `plugin.wasm` uses `github.com/extism/go-pdk` v1.1.3.

## What it does

Not signed in: **Sign in to GitHub** starts the device flow against `github.com/login/device/code` through `HTTPS_PROXY`. The view shows the user code with `deviceCode`. After approval the daemon reads the token and runs `gh auth login --with-token` on stdin. The token never goes to plugin.wasm, a view, a log, or an audit field.

Signed in: accounts table (login, scopes, active), scope badges for the active account, **Use this one**, **Sign out**, **Sign in to another account…**, **Refresh**. A note says Git uses the active account for github.com when its token source is GitHub CLI.

## gh on the Mac

Plain `gh` in a Mac terminal uses an open vault's sign-in, and the Mac's own `gh` login when no vault with GitHub CLI is open. Nothing to set up.

While an open vault has this plugin with its switch on, the app (`apps/macos/app/ghlink.go`) makes `~/.config/gh` a link to `<root>/gh-link/config`. The app writes both files there itself: `config.yml` is a copy of the user's `config.yml` with `http_unix_socket` added, naming the socket the app opened (`<root>/sockets/<vault>/github-cli/api.sock`), and `hosts.yml` names github.com, the login and the placeholder token. From the export below the app takes two things only: whether `config.yml` has content (the switch), and the login in `hosts.yml` when it has the form of a GitHub login (otherwise `vault-<vault>`). No other text of the plugin's reaches a file gh reads. The user's folder is renamed to `~/.config/gh.credential-vault-original` and never opened for writing; a copy is kept in `<root>/gh-link/backup`. With several such vaults open it uses the top one in **All vaults**. When none is open any more, at app quit, or at the next start after a crash, the app removes only its own link and renames the folder back. It checks every 2 seconds. A `~/.config/gh` that is a link of the user's or a file, or an aside folder that already exists, is left alone (logged). While linked, what gh saves (`gh config set`, `gh auth login`) lands in the app's folder, not the user's.

The export holds two files the plugin writes:

- `config.yml`: `http_unix_socket` names the `api` channel's socket (`<root>/sockets/<vault>/github-cli/api.sock`, 0600), `git_protocol: https`.
- `hosts.yml`: the active login and the placeholder token `cv-vault-placeholder`.

gh sends every API call as plain HTTP over that socket, with the real host in `Host`. The daemon's proxy (`cli/apiproxy.go`) accepts only `api.github.com`, `github.com` and `uploads.github.com` (403 otherwise). It drops the incoming `Authorization`, `Cookie`, proxy and forwarding headers, adds `token <vault token>` read with `gh auth token` (cached a minute, cleared on sign-in, switch and sign-out; a token that was being read while one of these ran is read again, not used), and forwards over HTTPS through the vault's egress. It strips `Set-Cookie` from answers. With no sign-in it answers 401 naming the vault.

The token is kept from coming back. Only `GET`, `HEAD`, `POST`, `PUT`, `PATCH` and `DELETE` are sent on; any other method (`TRACE`, `CONNECT`, ...) gets 405 before the token is read. An answer that holds the token the proxy added does not reach the Mac: in any header, including an early (1xx) answer's, which is left out. Bodies are read too: the proxy drops the caller's `Accept-Encoding`, the vault's transport asks for gzip and undoes it, and every body that is not an upgraded connection is searched as it passes. Characters at the end of what has arrived that a token could be made of (letters, digits and `-._~+/=`, up to a token's length) wait for the next ones; everything else goes on at once, so logs and downloads stream line by line as before. An answer that breaks off on the way ends without what was waiting. A small text or JSON answer (at most 64 KiB, of a known length) that holds the token is refused whole with 502; in any other body the answer breaks off before the token (the connection is cut, so the client sees a failed transfer). A trailer that holds it is dropped. A small text answer in a compression other than gzip is refused with 502, since it cannot be read. Answers that were gzip upstream arrive plain, without `Content-Length`.

The channel is `http: true`. A lock keeps it bound, so gh prints `vault <name> is locked` (503) at once. Destroy and remove stop it. After the app restarts, a locked vault has no socket until it is first unlocked, so gh reports the missing socket.

Limits:

- `gh repo clone`, `gh pr checkout` and pushes run git, and `gh auth git-credential` hands git the placeholder. They work when the same vault's Git plugin serves `github.com`, because its proxy replaces credentials too.
- `gh auth login`, `logout` and `refresh` on the Mac only rewrite the exported files. Sign in from the tab.
- Any program running as the user can use the socket while the vault is open and the switch is on. That is the same as the git and kubectl channels: the unlock window is the consent.
- `gh auth status` shows the placeholder's account. The scopes come from GitHub's `X-OAuth-Scopes`, through the proxy.

`itest/vm` `TestHostGhThroughVault` proves it in a real vault with the Mac's own gh: signed out (the proxy's 401), a made-up token (GitHub's own "Bad credentials", so the call left the vault with the vault's token), locked (503 in under 100 ms), then unlocked again.

## Daemon protocol (control)

Newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`.

| Method | Params | Result |
|---|---|---|
| `status` | none | `{signedIn, active, accounts:[{login, host, active, scopes}], login:{state, code?, url?, error?}}` |
| `login` | none | `{login:{state, code, url}}` — starts the device flow if idle |
| `loginCancel` | none | `{ok:true}` |
| `macSwitch` | `{on}` | `{on}`: whether the `api` channel serves gh on the Mac |
| `switch` | `{user, host?}` | status after `gh auth switch` |
| `logout` | `{user?, host?}` | status after `gh auth logout` |
| `cv/git/v1/git-hosts` | — | `{signedIn, account, hosts}` |
| `cv/git/v1/git-credential` | `{host}` | `{username, token, scheme}` |

The two `cv/git/...` methods are the git integration: Git's proxy asks for them through the vault's supervisor, daemon to daemon. `git-hosts` lists the hosts gh has an account on (the active `github.com` login names the account). `git-credential` gives the active account's token, `basic` with user `x-access-token`, only for a host in that list. The vault refuses integration methods that come from the Mac, so plugin.wasm cannot ask for the token. Status, views, logs, and audit entries never include the token.

`login.state` is `idle`, `starting`, `waiting`, or `error`.

## Screen states

- Signed out: warning status, **Sign in to GitHub**.
- Waiting for the code: same, plus `progress` until the code arrives, then `deviceCode` (`https://github.com/login/device`) and **Cancel**.
- Signed in: ready status, accounts table, badges, the Git note.
- Error: error status with **Fix** (`github-refresh`).

Button ids: `github-sign-in`, `github-sign-in-another`, `github-refresh`, `github-use`, `github-sign-out`, `github-cancel`. Table id: `github-accounts`. Table select is `single`. **Use this one** has `needs: github-accounts`.

## Manifest

Copied from the agreed sample, with author `credential-vault`, both linux daemon assets, the `api` unix channel (`http: true`) on daemon `cli`, exports `gh/{{vault}}/config.yml` and `gh/{{vault}}/hosts.yml`, and:

```yaml
tools:
  gh:
    version: ">=2.108 <3"
    from: "github:cli/cli"
```

`from` is required: the resolver only treats `kubectl` as a built-in name. No secret channel: sign-in is the device flow, not a typed token.

## Environment

The supervisor sets `CV_VAULT`, `CV_CONTROL_SOCKET`, `CV_DATA_DIR`, `HTTPS_PROXY`, and copies `PATH` and `SSL_CERT_FILE`. The daemon sets `GH_CONFIG_DIR`, `GH_TELEMETRY=false`, and the update-notifier switches. Tests may set `CV_GH_BIN`, `GH_CONFIG_DIR`, `CV_GITHUB_ORIGIN`, and `CV_GH_POLL_MS`.

gh state lives only in that config dir:

1. `GH_CONFIG_DIR`, when the environment sets it (development and tests).
2. Otherwise `gh/` inside `CV_DATA_DIR`, the plugin's private folder on the vault disk. A sign-in survives lock and unlock, and goes when the plugin is removed, because the supervisor deletes that folder.

Without either, the daemon refuses to start. It never falls back to a fixed path, the control socket's folder or a shared temp folder, which would outlive the plugin.

gh is found at `CV_GH_BIN` or on `PATH`.

## Tests

```
cd plugins/github-cli
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

- Daemon tests: unix sockets in `t.TempDir()`, stand-in gh, local device-flow server (pending then success), switch/logout/token, output cap, SIGTERM.
- With `-tags fakes`: the same login against `core/fakes/internet`.
- Wasm: builds `plugin.wasm`, runs it in `core/wasmhost` with a fake host, validates every view with `spec/components`, checks each button and the table select.
- Dist: `make dist`, SHA256SUMS, manifest digests, `spec/manifest`, no `/Users/` or home path.
- Engine (`engine_test.go`, `-tags fakes`): install `dist/`, unlock, signed-out view, sign-in, approve the fake GitHub device flow, signed-in view, lock. After the run, `/tmp/cv-github-cli-prod` must not exist.

## Decisions

- Device flow is done by the daemon, then the token is handed to gh on stdin. That avoids parsing gh's login prompt and keeps the token out of argv.
- Table cells are strings, so scopes also appear as badges under the table.
- The source manifest keeps placeholder digests. The build writes real ones into `dist/cvplugin.yaml`.
- The daemon does not import the app module.
- gh config lives in `CV_DATA_DIR/gh`, so removing the plugin removes the sign-in.

## Open issues

- Engine tests put a stand-in `gh` on `PATH`. A real install unpacks `gh_{version}_linux_{arch}.tar.gz` member `gh_{version}_linux_{arch}/bin/gh` and checks `gh_{version}_checksums.txt`.
- `/init` puts `/root/.cv/tools` on `PATH`. The supervisor copies that `PATH`.
- `git-credential` returns the secret to Git's proxy only. Neither side logs it.
- gh 2.108 may ask about expiring tokens on a TTY. The daemon uses `--with-token` and `GH_PROMPT_DISABLED=1`.
- The plugin asks for runtime `certs`. Check: `["gh","--version"]`. A headless arm64 vault printed `gh version 2.108.0`.

**gh in Terminal switch.** The tab's `gh-on-mac` switch (on by default, kept per vault in the plugin store) decides whether gh on the Mac follows this vault. Off writes empty `gh/<vault>/config.yml` and `hosts.yml`; the app's gh link only follows a vault whose exported `config.yml` has content, so gh stays on the user's own login. Off also closes the `api` channel for every program: the plugin tells the daemon the state (`macSwitch`) at the start, whenever the tab is read and at each change, and the proxy answers 403 while it is off, before a token is read. Git keeps the sign-in, and so does the tab.

A daemon that has not been told serves nothing. A request waits up to 10 seconds for the word, which covers the moment after an unlock. The state is kept next to the control socket (`cli/switch.go`), in memory, so a daemon that is started again while the vault is open knows it, and a lock forgets it. A setting that cannot be read counts as off.
