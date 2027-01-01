# Git plugin

First-party plugin. git on the Mac talks plain HTTP to the vault's `git` channel. The proxy daemon forwards smart-HTTP to the real host over HTTPS and adds a token only for hosts this vault serves. Signing keys are made in the vault; the private half never leaves.

The module is `github.com/dlebee/credential-vault/plugins/git`. It replaces the app module with `../..`. `plugin.wasm` uses Extism go-pdk v1.1.3.

## Layout

```
plugins/git/
├── cvplugin.yaml
├── Makefile
├── wasm/          plugin.wasm
├── proxy/         HTTP proxy daemon
├── agent/         SSH agent daemon
├── testdata/      stand-in helper for tests only
└── dist/          release folder (gitignored)
```

## What it does

`start` reads the `git`, `ssh`, and `secret` channels and `helper` (the absolute path of the app's command-line helper on the Mac, or empty). It syncs the proxy, lists signing keys, and hands the app the data for `{{vault}}.gitconfig` with the `gitConfig` host method: the channel token, the host rows that are on, and the signing key. plugin.wasm never writes git config text; the app checks the data, renders both files (`core/gitconfig`) and rebuilds the shared `config` itself. plugin.wasm has no `merge`. `gitConfig` is in every Credential Vault from 0.9.0 on.

The screen uses `tabs`: **Hosts** and **Signing keys**. Hosts starts with the git-on-this-Mac switch (`use-on-mac`) and the vault's git version (what used to be the Setup tab), then one row per host: a `switch` (`host:<id>`) and an **Edit** button (`edit:<id>`). A host switched off (`setHostOn`, stored as `off`) is left out of `{{vault}}.gitconfig`, so git on the Mac uses its own login there, and the proxy refuses it with "turned off on Git's Hosts tab". Every click, toggle, select, and submit is handled in `ui`. Making a key is slow: `ui` returns a busy view with `progress` at once, the agent daemon makes the key, then notifies `makeKeyDone`. The app delivers that as `ui` `notify` and redraws. Other host and key clicks finish in one daemon call.

Token sources:

- `auto` (default): the plugin in the vault that signs in to the host, through the git integration. The proxy reads `CV_INTEGRATION_SOCKET`, lists providers of `v1/git-hosts`, and asks the first signed-in one whose hosts cover the request's host for `v1/git-credential`. GitHub CLI serves `github.com` (`basic`); Azure CLI serves `dev.azure.com` and `*.visualstudio.com` with an Entra token (`bearer`, with expiry). Host lists are reused for 30 s; tokens until 2 min before expiry, at most 2 min; a 401 drops both. With no provider, a pasted token is used. Stored `gh` and `az` sources read as `auto`.
- `paste`: only a pasted token, `prepareSecret` then `askSecret`. The typed bytes go to the proxy `secret` channel and stay in the vault.

A pasted token belongs to the hosts its row names when it is pasted. The proxy stores those names beside the token (`tokenHosts` in `proxy.json`) and uses the token only for a request to a host one of them covers, and only while the row still has that name. The row id alone never selects a token: `git.corp.com` and `git-corp.com` both give the id `git-corp-com`. A name a row gains later gets the token only after it is pasted again. **Remove** deletes the host's token from `proxy.json` in the same write as the row, drops a paste that was prepared for it, and drops the cached sign-in answers.

A `proxy.json` written before the names were stored (the app up to 0.14.0) is read once at start: a token whose row names one host (or is Azure DevOps' own two names) is bound to it and keeps working; a token with no row (its host was removed earlier) is deleted; a token whose row names several hosts is deleted, the row is marked (`pasteAgain`), the Hosts table shows "set the token again" for it, and git gets "vault: the token stored for <host> could not be tied to one host, so it was deleted: set the token again on Git's Hosts tab". Pasting a token clears the mark.

The proxy requires `X-CV-Token` (the local channel token written into the export); a Git LFS download link it made itself has a ticket instead (see Redirects). A request whose `Host` is not this machine's own address (`127.0.0.1`, `localhost`, `[::1]`, or `127.0.0.1` spelled `[::ffff:127.0.0.1]`, any port) gets 400, so a web page that points its own name at the port is not served. It drops incoming `Authorization` and `Cookie`, adds the host token only for a matching host, maps upstream 401 to 403, and refuses a push unless that host allows push.

With push denied, these get "vault: pushing to <host> is turned off in this vault": `git-receive-pack` and its `info/refs`, a `PUT` of an LFS object, taking an LFS lock (`POST info/lfs/locks`), unlocking (`POST info/lfs/locks/<id>/unlock`, also with force), and an LFS batch whose `operation` is anything but `download`. Downloads, the list of locks and `locks/verify` (git-lfs asks it before a push) keep working. To tell a download from an upload the proxy reads the batch request, up to 1 MiB (git-lfs puts 100 objects of about 100 bytes in one), and sends it on byte for byte. It refuses a batch the git host could read in another way: one not sent as JSON or with more than one `Content-Type` header (415), not one JSON object, or with `operation` twice or in other letter case (400), or over the limit (413). Only the body decides: the request goes to the git host without its query, so `?operation=upload` on the address names nothing. With push allowed the request is not read and its query is left.

Each kind of path takes only the methods git and git-lfs use for it; anything else (`TRACE`, `OPTIONS`, `HEAD`, `DELETE`, ...) gets 405 before a token is read, so a method that makes a server repeat the request never carries one:

| Path | Methods |
|---|---|
| `info/refs` | `GET` |
| `git-upload-pack`, `git-receive-pack` | `POST` |
| `info/lfs/objects/batch`, `info/lfs/verify` | `POST` |
| `info/lfs/objects/<oid>[/<size>]`, `gitlab-lfs/objects/<oid>[/<size>]` | `GET`, `PUT` |
| `info/lfs/locks` | `GET`, `POST` |
| `info/lfs/locks/verify`, `info/lfs/locks/<id>/unlock` | `POST` |

No answer that holds the token the proxy added goes to the Mac. The proxy knows the token in three forms: as it is, the `Authorization` value it sent, and the base64 of `user:token`. For every answer, whatever the path and status:

- a header name or value that holds it: the answer is refused with a 502, "vault: the answer from <host> contains the vault's token, so it was not passed on: ask the host's administrator", and none of the answer's headers are passed on;
- every body is read as plain bytes: the proxy removes the caller's `Accept-Encoding`, so Go's transport asks the host for gzip itself and undoes it. git on the Mac gets the answer uncompressed (it travels over loopback). An answer in an encoding the transport did not undo is refused with a 502 ("is compressed in a way the vault cannot read"). An answer without a body (`Content-Length: 0`, 204, 304, the answer to `HEAD`) has nothing to read: it is passed on, without its `Content-Encoding`;
- an answer of a text, JSON, XML or `message/*` content type, or with no content type, that fits in 64 KiB is read whole before any byte is sent, and refused with the same clean 502 when it holds the token (a JSON answer is also read as JSON, so escapes do not hide it);
- every other body, pack data and LFS objects included, and the rest of a longer text answer, is searched while it streams. The proxy passes bytes on as they arrive. Only characters at the end that a token or its base64 could be made of (letters, digits and `-._~+/=`, with `Basic ` or `Bearer ` in front, up to the length of the longest form) wait for the next ones, so a token that comes in pieces is found before its first byte goes out, and a progress line with its line end is not delayed. With a pasted token that has any other character, as many bytes of any kind wait. An answer that breaks off on the way ends without what was waiting. On a match it stops, closes the host's answer and breaks the connection to the caller: git sees a cut-off answer (an error, never a complete answer) and no part of the token that completes it. Nothing else is buffered;
- a trailer that holds it is dropped (the body has gone by then), and interim `1xx` answers are not passed on, because their headers cannot be checked.

A token shorter than 8 characters is not searched for as it is (it would be found by chance in honest pack data and break every fetch); its `Authorization` value and base64 form are still searched for. Real host tokens are 20 characters or more. One limit: each answer is searched by itself, so a hostile git host that repeats the request's `Authorization` in a body and serves that body in pieces over several `Range` requests can give a caller one harmless piece per answer.

Git LFS: a host's answer to `info/lfs/objects/batch` names the follow-up requests, and some hosts (Gitea, Forgejo, GitLab) put a credential in each one, sometimes the very `Authorization` the proxy sent. The proxy reads every batch answer (up to 8 MiB) before it goes to the Mac:

- A link to the same git host is rewritten to the address the request came in on (`http://127.0.0.1:<port>/<host>/...`; a download link gets a ticket, see Redirects), and its `Authorization`, `Proxy-Authorization` and `Cookie` headers are dropped. git-lfs then sends the download, upload or verify through the vault, which adds the token itself. The paths the proxy serves for these by itself are `info/lfs/objects/<oid>`, `info/lfs/objects/<oid>/<size>`, `info/lfs/verify`, and GitLab's `gitlab-lfs/objects/<oid>` and `gitlab-lfs/objects/<oid>/<size>`. A `PUT` to an object path is an upload and needs the host's push switch.
- A link to the same git host with any other path (Gogs writes `info/lfs/objects/basic/<oid>`, GitHub Enterprise Server `/storage/lfs/<n>/objects/<oid>`, Bitbucket Data Center `/rest/git-lfs/storage/...`) is rewritten the same way and gets a ticket (`?cv-ticket=<end>.<mac>`, see Redirects) for that address exactly as the host wrote it, path and query, and for one method: `GET` for `download`, `PUT` for `upload` (signed only while the host's push switch is on, and checked again when it is used), `POST` for `verify`. The ticket ends when the action does (`expires_in`, else `expires_at`, as git-lfs reads them) and after 24 hours at the latest. Without a valid ticket such an address gets the usual 403, with or without the local token, so no caller can make the proxy ask a git host for a path of its own choosing. The download link is asked without the local token, like every download link; upload and verify links need the local token as well as the ticket. A link of any other action name with such a path gets no ticket.
- A link to the same git host whose path a client may read as another path is not passed on: a `.` or `..` part (also written `%2e`), an encoded slash (`%2f`) or a backslash (also `%5c`). Behind the channel's address the first part of a path names the git host, so such a link could end at another host of the vault. The whole answer is refused.
- The answer is read the way git-lfs reads it: `href`, `header`, `expires_in` and `expires_at` count in any letter case (`Href`, `HEADER`), the last of a repeated name is the one used, and repeated `header` objects are joined. An answer that has a link, a header or a repeated name is always written again from what was read, each name once and in lower case, so git-lfs cannot read anything from it that the proxy did not.
- A link to any other host (a presigned storage link, as GitHub uses) keeps its href and headers. Only an `Authorization` that holds the vault's token is removed, there and anywhere else in the answer.
- The answer is refused with a 502 and a "vault: the Git LFS answer from <host> ..." message when it is over the limit, is not a JSON object (for a 2xx status), uses a content encoding the proxy cannot read, names an address on the git host that cannot be passed on safely, or still holds the vault's token after the rewrite. An answer with no link, no header and no repeated name (the host's error answers, mostly) goes on byte for byte.

Every other response gets the checks above.

Redirects: git and git-lfs follow a redirect with the headers of the first request, so the local token would go wherever the git host points. The proxy never passes on a git host's `Location` as it is:

- A 3xx to the same git host, relative or absolute, is rewritten to the channel (`http://127.0.0.1:<port>/<host>/...`), so a renamed repository keeps working. The new address has to be one the proxy serves with the same method and push setting; if not (a sign-in page, for example), git gets a 403 that says so.
- Another name of the same row on the Hosts tab counts as the same git host, because the vault uses the same token for it: Azure DevOps' row names `dev.azure.com` and `*.visualstudio.com`, and a redirect from one to the other is rewritten to the channel under the new name (a ticket is made for the new name). A name that has a row of its own, a name of another row and an unknown host stay another host.
- A 3xx to any other host, or to another port, is a 403: "vault: <host> sent this request on to <other>, and the vault does not follow it there: change the remote to <other>, and add that host on Git's Hosts tab if it is not there yet".
- `Location` on an answer that is not a 3xx is dropped. git and git-lfs do not follow `Refresh` or `Content-Location`.
- LFS downloads are the exception, because some git hosts answer them with a redirect to a storage host. In a batch answer the link to download an object from the git host is written as `http://[::ffff:127.0.0.1]:<port>/<host>/...?cv-ticket=<end>.<mac>`. That is the same address as `127.0.0.1`, but the exported `http.http://127.0.0.1:<port>/.extraHeader` rule does not match it, so git-lfs sends no local token. The ticket is an HMAC, keyed with the local token, over that one address and an end time 24 hours later; it is good for `GET` of that object only and is taken off before the request goes to the git host. Such a request, and only one that came without `X-CV-Token`, may be redirected to another host. Uploads and verify calls carry the local token, so a redirect of theirs to another host is refused.
- A link with another path shape (see Git LFS) has a ticket of the second kind: an HMAC over the method, the end time and the address as written. A request that came with one may be redirected to another such address on the same git host; the new address gets a ticket for the same method and the same end time. The same rule for other hosts applies: only the download, asked without the local token, is sent on to one.

## Hosts

Git declares no hosts and adds none for you (`networkRules: static: [], dynamic: true`). Sources are added on demand, like Kubernetes clusters:

- **Add a git source…** lists the plugins in the vault that sign in to git hosts (`sources`: GitHub CLI · github.com, Azure CLI · dev.azure.com, with the account or "not signed in yet"), then **Your own host**.
- A plugin source is the whole provider. Adding it asks the vault, with the person's unlock method (`askHosts` with `via`; one prompt naming every host, or for a longer list the app's review window and then one approval, or prompts in parts where that window cannot be shown), for the concrete hosts it can't reach yet, each recorded as added by git, provided by that plugin. github.com is declared by GitHub CLI for gh, so it does not prompt. If a later part of such a split is refused, Git gives back the hosts earlier parts allowed and the source is not added. Once every part is approved, `addSource` stores the provider's hosts with push denied. A `*.domain` pattern (Azure DevOps' `*.visualstudio.com`) cannot be asked: it is stored for tokens, and a concrete host is added by hand if needed.
- **Your own host**: one exact host, asked with `askHost`, token source `auto`, then **Paste a token…**.

The proxy checks the supervisor's provider list every 10 s (local, nothing leaves the vault) and notifies `hostsChanged`, so the tab shows who signs in to each host now; nothing is added on that notice. A cached "signed out" is checked again before git is told to sign in.

## Use on this Mac

Off by default. While off, git on the Mac never touches the vault. Switching **git on this Mac goes through this vault** on asks the app (host method `macHookup`, op `on`) to add one marked block to `~/.gitconfig`:

```
# >>> credential-vault: git through your vaults (the app adds and removes this block)
[include]
	path = <app data>/git-hookup/config
# <<< credential-vault
```

Each vault has its own switch. The file in the block is the app's and includes the settings of the vaults that are on, so git sends the exact hosts Git serves there (github.com, dev.azure.com, ...) through them; while such a vault is locked and no other open vault that is on has the host, those commands fail instead of using the person's own login. When two vaults have the same host, git uses the open one, and of two open ones the top one in **All vaults**; the same goes for the signing key. Off in one vault changes nothing in another. The block goes in with the first vault and out with the last, and nothing else in the file changes. An include of the shared `exports/git/config` that the person added by hand reads as `manual` and is left alone. The app does the edit, not plugin.wasm, and only for the official Git plugin; each change is audited as `mac.hookup.on` / `mac.hookup.off`. Turning it on asks for Touch ID in the app's own prompt ("Let git on this Mac use vault prod through plugin Git (git): the app adds it to ~/.gitconfig."): the switch is only an event plugin.wasm receives, so its request alone does not turn the hookup on. Turning it off asks nothing. An app before 0.19 (Windows: 0.6) has one switch for all vaults; when it was on, every vault with Git is on after the app's update.

## Exports

- `config`: shared `[include]` of each vault's `<vault>.gitconfig`.
- `{{vault}}.gitconfig`: `insteadOf` rules for exact hosts and the local extraHeader. The app writes this file with `core/gitconfig.Render` from the data plugin.wasm sends.

After **Use to sign commits**:

- `gpg.format=ssh` and `user.signingkey` (the public key) are always written. Those two settings replace the person's own signing key in every repo that reads the global include.
- When `start` gave a helper, the export also sets `commit.gpgsign=true` and `gpg.ssh.program` to the **bare helper path**, quoted in git config syntax:

  ```
  [gpg]
  	format = ssh
  [gpg "ssh"]
  	program = "/Applications/Credential Vault.app/Contents/MacOS/cv-helper"
  [user]
  	signingkey = ssh-ed25519 AAAA… work@prod
  [commit]
  	gpgsign = true
  ```

  git runs `gpg.ssh.program` as one executable and appends ssh-keygen's flags. It does not split a command line, so the export cannot set `gpg.ssh.program` to `<helper> ssh-keygen --vault <vault>`: git would try to exec that whole string as a file name. The file does not write a vault name. `[gpg] ssh.program` is not `gpg.ssh.program`; git rejects that file.
- When `start` gave no helper, the export never sets `commit.gpgsign`. A plain `git commit` keeps working. `git commit -S` still works if `SSH_AUTH_SOCK` is set to the vault ssh socket by hand. The Signing keys tab says this.

The export does not set `core.sshCommand`.

### Helper contract

The macOS app helper is not in this plugin. When git signs, it execs the helper with ssh-keygen's arguments only:

```
<helper> -Y sign -n git -f <public key file> <buffer>
```

git passes no `--vault` and no other plugin arguments. The helper must:

1. Detect ssh-keygen mode from those arguments (`-Y`, `-n git`, `-f`).
2. Read the public key from the file named by `-f`.
3. Find the open vault whose agent holds that public key.
4. Set `SSH_AUTH_SOCK` to that vault's ssh channel socket.
5. Run `ssh-keygen` with the same arguments git passed.

With two vaults, matching the public key is how the helper chooses. A shared `[credential-vault] vault = …` key cannot do that: every included per-vault file would write it, and the last include would win.

The testdata stand-in helper (tests only) does the same git invocation and uses `CV_GIT_TEST_SSH_SOCK` as that vault's ssh channel. The CLI form `<helper> ssh-keygen --vault <vault>` is what a person runs; the Signing keys tab shows it as a copyLine.

Each daemon keeps state in `CV_DATA_DIR`.

## Wildcard hosts

The proxy matches `*.domain` at request time (one label, then the suffix). A row that names the host exactly decides before any `*.domain` row that also covers it, whichever was added first: with `*.visualstudio.com` (push allowed) and `prod.visualstudio.com` (push denied, or switched off) in the table, `prod.visualstudio.com` is refused as its own row says, and only that row's token is used for it. git's `url.<base>.insteadOf` rewrites a URL that **starts with** a literal prefix. It has no glob. `insteadOf = https://visualstudio.com/` does not match `https://org.visualstudio.com/`. `insteadOf = https://` would send every HTTPS remote through the vault, including hosts this vault does not serve, and those remotes would fail while the vault is locked. `http.https://*.domain/.proxy` can name a wildcard host, but that path is HTTP CONNECT: git would TLS to the real host and the vault could not add a token. So the export writes `insteadOf` only for exact hosts. A `*.domain` entry still appears on the Hosts tab and still matches if a request reaches the proxy (for example after the person adds an `insteadOf` for one concrete subdomain).

## Daemon protocol

Control is newline-delimited JSON-RPC 2.0.

**proxy**

| Method | Result |
|---|---|
| `ping` | `{pong, vault, time}` |
| `status` | hosts (no secrets), local channel token, git version |
| `setHosts` | merge host patterns (older installs passed a `hosts` variable; current Git declares none) |
| `listHosts` / `addHost` / `saveHost` / `removeHost` | host table; `removeHost` also deletes the host's pasted token |
| `prepareSecret` | remember which host the next secret belongs to; the secret is refused if that host is gone when it arrives |
| `gitVersion` | `git --version` through the Runner |
| `export` | local token and public host list |

The `git` channel is HTTP. Paths are `/<host>/<repo>/…`. The `secret` channel is the askSecret pipe: 4-byte big-endian length, bytes, then `ok\n`.

**agent**

| Method | Result |
|---|---|
| `ping` | `{pong, vault, time}` |
| `listKeys` | public keys only |
| `makeKey` | `{started:true}`; notifies `makeKeyDone` when the key exists |
| `useKey` / `deleteKey` | update the signing key |

The `ssh` channel speaks the ssh-agent protocol (`REQUEST_IDENTITIES`, `SIGN_REQUEST`). It lists and signs with one key only, the one chosen with `useKey`; any other key of the vault is not listed and a request to sign with it fails. A new key does not sign until `useKey`. A key made before this rule (no `needsUse` in `keys.json`) that is the vault's only key and was never chosen keeps signing, until a key is made, chosen or deleted. That is decided once and written down: when the agent reads a `keys.json` with more than one key or with a chosen key, and on every make, use and delete, it sets `needsUse` on every key. So deleting a key never makes a key that was not chosen start to sign. The agent does not look at what it signs: any data the chosen key is asked to sign gets a signature.

## Manifest changes

Copied from `docs/rewrite/samples/manifests/git.cvplugin.yaml`, then:

- author `credential-vault`, both linux daemon assets
- `tools.git` is a mapping with `from: "github:git/git"` because the resolver has no built-in git source
- proxy gains a unix `secret` channel for pasted tokens

## Screen states

- Hosts: table (`select: single`), edit form, Add a host, Paste a token
- Signing keys: table, copyLine of the public key, Make / Use / Delete. With a helper: note that signing settings replace the person's key, that git runs the helper with ssh-keygen's arguments, and that the helper finds the vault by matching the public key; plus a copyLine of `<helper> ssh-keygen --vault <vault>`. Without a helper: note that `commit.gpgsign` is not set, and a copyLine of the ssh socket for `SSH_AUTH_SOCK`
- Setup: include `copyLine`, Fix / Check setup, git version, and the same signing and wildcard notes
- Warning status with `fixId: git-fix` while the include is not marked done
- Busy: `progress` while the agent makes a key

## Tests

```
cd plugins/git
go vet ./...
go test -race -count=1 ./...
go test -race -count=1 -tags fakes ./...
```

`agent/active_test.go` checks that only the chosen key is listed and signs, what an older `keys.json` does, and that deleting a key makes no other key sign. Daemon tests use unix sockets in `t.TempDir()` and stand-in `git` / `az` binaries. GitHub smart-HTTP tests (`-tags fakes`) talk to `core/fakes/internet` through `HTTPS_PROXY`. The wasm test builds `plugin.wasm` and runs it through `core/wasmhost`: without a helper the export has no `gpgsign`; with a helper it sets `gpgsign` and `gpg.ssh.program`. Both wasm signing exports are parsed with real `git config --file --list`. `render_test.go` renders a helper path that contains a space, parse it with git, and run `git commit -S` through the testdata stand-in helper (skipped clearly if git or ssh-keygen is missing). The dist test checks SHA256SUMS and that no file contains `/Users/` or the home directory. The engine scenario (`-tags fakes`) installs `dist/` on fakes, builds the daemons with `-tags fakes`, and drives unlock, view, paste token, fetch through the proxy, signing, a plain commit, and lock. With no helper the export has no `gpgsign` and a plain commit works while `SSH_AUTH_SOCK` is not the vault. With the testdata stand-in helper, `git config --file` reports `gpg.ssh.program` as the helper path and `git commit -S` signs through the exported config (skipped clearly if `ssh-keygen` is missing). Pasted-token delivery is checked with the daemon's `hasPaste` flag and a successful authenticated fetch, not a secret sink. `proxy/lfs_test.go` checks Git LFS batch answers against stand-in hosts that answer as Gitea, GitLab and GitHub do, and runs real `git lfs` (download, upload, verify) through the proxy with only the local token, also against a host with another link shape (skipped clearly if git-lfs is missing). It also checks links of other shapes and their tickets, links that could lead to another host, and answers with names in other letter case or repeated. `proxy/answer_test.go` checks the method list and that answers holding the token (header, text or JSON body, trailer, interim answer) do not reach the caller while honest answers pass unchanged. `proxy/pushoff_test.go` checks what push denied refuses and what it leaves, and runs real `git lfs` fetch, checkout, pull, push and lock against a host with push denied (skipped clearly if git-lfs is missing). `proxy/redirect_test.go` checks where redirects lead (also between the names of one row), the `Host` check and the tickets, and runs real `git` (a renamed repository, a redirect to another server) and real `git lfs` (a download redirected to a storage host) to check that no other server sees the local token (skipped clearly if a tool is missing). `proxy/scan_test.go` checks the streaming search (a token split across reads, at the very end, in a gzip answer; a multi-megabyte answer passed on while it arrives; a very short token) and runs real `git` clone, fetch and push against `git http-backend` behind a stand-in that gzips its answers (skipped clearly if git or `git-http-backend` is missing). `proxy/state_test.go` checks that a removed host's token leaves `proxy.json`, that a token is used only for the hosts it was pasted for, the three first-run cases for an older `proxy.json`, and that an exact row decides before a `*.domain` row.

## Decisions

- Token injection uses `url.insteadOf`, not `http.proxy`. HTTP CONNECT plus TLS cannot add a token without intercepting TLS.
- The local `X-CV-Token` is written into the export so git can reach the channel. It is not a host credential. Host tokens never go to plugin.wasm, the view, logs, or audit.
- Pasted-token UI label is "a token you paste", matching this brief. The approved screens say "token set in the Shell".
- plugin.wasm cannot read `~/.gitconfig`. Setup status is a store flag. Fix shows the include line; **I added the include** marks setup done.
- Wildcard hosts (`*.domain`) match at request time. `insteadOf` cannot enumerate them; see **Wildcard hosts**.
- `/init` puts `/root/.cv/tools` on `PATH`. The supervisor copies that `PATH`. The daemon looks up `git` and `az` on `PATH`.
- Production daemons have no test secret hook. A normal build of each daemon is checked for test-only variable names.
- `core/fakes/internet` has no CONNECT proxy of its own. Daemon tests run a loopback CONNECT forwarder that dials `inet.DialContext`, because the proxy daemon reaches GitHub through `HTTPS_PROXY`.
- git 2.46 execs `gpg.ssh.program` as argv[0]. The export therefore stores the helper path, not a command line with `ssh-keygen --vault`.
- The per-vault gitconfig text lives in `gitconfig` so plugin.wasm and the tests share one writer.

## Open issues

- The macOS app helper is not in this plugin. Until it exists, `start` passes an empty helper, the export does not set `commit.gpgsign`, and `git commit -S` needs `SSH_AUTH_SOCK` set by hand. When the helper exists it must follow **Helper contract**: git will invoke it as `<helper> -Y sign -n git -f <public key file> <buffer>`, and the helper finds the vault by matching that public key against the open vaults' signing keys.
- Wildcard `insteadOf` rules are not written; git has no glob form. See **Wildcard hosts**.
- Setup cannot edit the user's `~/.gitconfig`.
- `/init` puts `/root/.cv/tools` on `PATH`. The supervisor copies that `PATH`.
- e17 NOTES.md was not present at the named lab path.
- `core/fakes/internet` does not host GitLab, Bitbucket, or Azure DevOps, so daemon tests cover a non-matching host as a vault 403 rather than an upstream request with no token.

## Tools

`git` comes from `azl3:git` (`kind: rpm`, member `usr/bin/git`). GitHub publishes no git binary releases. Runtimes: `libc`, `shell`, `git`, `certs`. Check: `["git","--version"]`. A headless arm64 vault printed `git version 2.45.4`.
