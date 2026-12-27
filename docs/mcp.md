# MCP: letting Claude see your vaults and ask to unlock them

credential-vault has an MCP server, so an AI app such as Claude Code or Claude Desktop can see which vaults exist, what each one signs in as, and whether it's open. It can also **ask** you to unlock one. Every unlock is a fresh Touch ID that names the app and quotes its reason. The server never returns credentials, tokens or command output.

Design and study: lab e18 (`credential-vault-lab/e18-mcp-pairing/NOTES.md`). Code: `src/cmd/cv/mcp*.go`, `identity.go`.

## Setup

MCP is **off** until you turn it on. While it's off, there's no `~/.cv/run/mcp.sock` and the launcher answers every tool with "MCP is turned off".

1. Open credential-vault → **Settings** (the sidebar's last row, ⌘, or the menu bar's Settings…) → **MCP**, and turn on **Let AI apps use credential-vault**.
2. Click **Add pairing…**, name the app (`Claude Code`, `Claude`, `Cursor` or your own), and click **Add**. No Touch ID: a pairing can only *ask*, and every unlock is a Touch ID that names it.
3. The sheet shows, with **Reveal code** and **Copy**:
   - **Claude Code**, one line:
     ```
     claude mcp add --transport http credential-vault http://127.0.0.1:7412/mcp --header "Authorization: Bearer cvp_…"
     ```
   - **Other apps**: the URL `http://127.0.0.1:7412/mcp` and the header `Authorization: Bearer cvp_…` (`X-API-Key: cvp_…` works too).

   **Show code** on a pairing brings them back later (the code is kept in `~/.cv/mcp/<name>.token`, 0600; `pairs.json` keeps only its hash). credential-vault never edits an app's config itself.

### Claude Desktop: one button

Claude Desktop's own "Add custom connector" only takes remote URLs, so it can't reach `127.0.0.1`. Instead, Settings → MCP has **Add to Claude Desktop**, which installs a Desktop Extension (`.mcpb`):

- The extension holds **no secret**, so it's the same file for everyone. A `claude-desktop-extension/v<version>` tag builds it (`credential-vault mcpb-build`), signs it with the Developer ID certificate (`mcpb sign`) and publishes it as a release (`.github/workflows/release-desktop-extension.yml`). Claude Desktop checks that signature against the macOS trust store; a trusted signature should show as signed rather than unverified (not yet seen in a real install).
- The app pins that release in `src/cmd/cv/manifest/desktop-extension.json` (version, URL, SHA-256, size), downloads it on the Mac, checks it and opens it in Claude, which shows its install dialog. Until a release is pinned, the app builds an **unsigned** copy itself, so Claude warns.
- It connects as a pairing named **Claude Desktop**, which the button makes (or keeps). Its code is in `~/.cv/mcp/claude-desktop.token`; the extension's script reads it, and finds the app through `~/.cv/run/helper`, which the engine writes when it starts. Unpairing "Claude Desktop" cuts it off; the button makes a new pairing.
- Settings reads Claude's installed copy (`~/Library/Application Support/Claude/Claude Extensions/*/manifest.json`, read only) and offers **Update** or **Downgrade** when its version differs from the pinned one.

To release a new extension: push `claude-desktop-extension/v<version>`, copy the pin from the job summary into `desktop-extension.json`, and release the app.

### Two ways in, same rules

- **HTTP** (what the app shows): `http://127.0.0.1:7412/mcp`, Streamable HTTP without sessions, one JSON-RPC message per POST, answered as JSON. Plain HTTP because it never leaves the Mac: it listens on 127.0.0.1 only, and only while MCP is on. The Host must be `127.0.0.1:7412` or `localhost:7412` (no DNS rebinding), a request with an `Origin` header (a web page) is refused, only POST with `application/json` is taken, and no code or a wrong one gets `401`. A client that hangs up during `unlock_vault` withdraws its Touch ID prompt.
- **stdio**: `credential-vault mcp` with the code in `CV_MCP_TOKEN` or a `--token-file`, for apps that only start a command (Claude Desktop's config file).

Both run each request through the same handler, which checks the code and looks the pairing up again every time.

Each pairing has its own name and code. The name is what every unlock prompt quotes, and it's yours, not the app's. Pair each app separately.

Each pairing in Settings → MCP has a switch: **off** closes its connections at once and refuses it until you switch it back on. **Unpair** deletes it and its token file. Neither needs Touch ID, because they only take access away. Turning MCP off closes every connection and removes the socket. An app with no pairing, or a wrong code, is refused with "not paired: add a pairing for this app in credential-vault → Settings → MCP".

Every MCP request is authenticated, over either transport. Until the engine accepts the code, nothing is served, not even `initialize` or the tool list. Over stdio, the launcher answers each request with an error saying what to do ("credential-vault isn't running…", "MCP is turned off…", "not paired: add a pairing…"), and retries on the next one.

## Tools

| Tool | Arguments | Returns |
|---|---|---|
| `list_vaults` | none | For each vault: name, `open`/`locked`, `openUntil`, `minutesLeft`, `windowMinutes`, memory, CPUs, plugins, network rule count, git hosts, Kubernetes contexts, the stand-in kubeconfig **path**, `accounts` (identity card), `canUnlock`, `canLock` |
| `describe_vault` | `vault` | The same for one vault, plus its network rules (host, why, from which plugin) and git setup (SSH, HTTPS, global or folders, hosts with preset, push switch and Azure DevOps orgs) |
| `get_vault_activity` | `vault`, `limit` 1-50 (default 20) | Recent audit entries for the vault, newest first, taken from the newest 2,000 entries of its log and filtered by an allow-list ([below](#what-get_vault_activity-returns)). Never commands, output, errors, repo paths or byte counts, and nothing a plugin wrote about itself |
| `whoami` | none | The pairing's name, scope, `canUnlock`, `canLock`, `pairedAt`, and `promptSays`, the exact template of the unlock prompt |
| `unlock_vault` | `vault`, `reason` (needed, ≤ 300 characters; a call without words is refused), `minutes` (optional, 1-1440, can only shorten), `extend` (optional, default false) | `{"vault","result","until","message","kubeconfig"}` where `result` is `unlocked`, `extended`, `already-open`, `denied`, `timeout`, `cancelled`, `failed`, `locked`, `busy` or `paused`. `failed` means the vault could not open or be kept open for a reason of the app's own; the message is a fixed sentence and never the engine's words |
| `add_temporary_rule` | `vault`, `host` (a name, or name:port), `minutes` (1-1440), `reason` (≤ 300 characters) | `{"vault","host","result","until","message"}` where `result` is `allowed`, `already-allowed`, `locked`, `blocked`, `denied`, `timeout`, `cancelled`, `busy` or `paused`. Asks for approval; the rule ends by itself and its connections are closed. A host that a rule already covers answers `already-allowed` (with `until` when that rule ends by itself): nothing is asked, nothing is changed, and it does not count as an approval |
| `remove_temporary_rule` | `vault`, `host` | `{"vault","host","result","message"}` where `result` is `removed`, `no-rule` or `locked`. Only rules the same pairing asked for, matched by the pairing's id (by its name only for rules recorded before ids were kept). No approval |
| `lock_vault` | `vault` | `{"vault","result"}` where `result` is `locked`, `already-locked` or `paused` (with `until` and `message`). No Touch ID. A pairing may always lock a vault it got the approval to open, once for each approval; of other vaults it may lock 3 in 10 minutes, and after that the answer is `paused` and the vault stays open |

- Each schema has `additionalProperties: false`, and unknown arguments are refused. There is no `client` or `name` argument: the name always comes from the pairing the token belongs to. The vault name must match `^[a-z0-9][a-z0-9-]{0,31}$`.
- A vault that doesn't exist and one outside the pairing's scope get the same answer (`no vault "x" for Claude`). Every pairing sees every vault today; per-vault scoping is in the record (`vaults`) but not in the app yet.
- Read tools carry `readOnlyHint: true`. `unlock_vault`, `lock_vault`, `add_temporary_rule` and `remove_temporary_rule` carry `readOnlyHint: false, destructiveHint: false, idempotentHint: true`.
- **Not exposed:** running commands, shells, reading credentials or kubeconfig contents, sign-ins, any setting (window, size, permanent rules, git, plugins), create, destroy, recover, reset.

### What get_vault_activity returns

Each entry is `{"time", "event", "plugin", "detail"}`. Only the kinds in this table are returned, and of each only the fields listed; every other kind and field is left out. The list is in one place, `activityKinds` in `core/mcp/activity.go`, and every engine adapter returns what `mcp.FilterActivity` gives it.

| `event` | `plugin` | `detail` fields |
|---|---|---|
| `vault.created`, `vault.configured` | | `memoryMB`, `cpus`, `for` (the unlock window) |
| `vault.unlocked`, `vault.kept-open` | | `for`; for an unlock a paired app asked for, `asked_by` (that app's pairing name); `reason` (the app's cleaned words) only when the caller is the pairing whose own `unlock_vault` call the log records for that unlock |
| `vault.window-shortened` | | `for` |
| `vault.locked` | | `cause` |
| `vault.unlock-failed` | | `stage` |
| `vault.shells` | | `allow` |
| `vault.recovered`, `vault.stopped`, `engine.locked` | | none |
| `plugin.install`, `plugin.update`, `plugin.remove` | the plugin id | `version` |
| `rules.add` | | `host`, `until` |
| `rules.delete`, `rules.expire`, `rules.block`, `rules.unblock` | | `host` |
| `rules.ask` | the plugin id | `host` |
| `egress.refused` | | `dst_host` and `dst_port`, only when the request named a valid port and the host has the shape of a host name (labels of letters, digits and hyphens); otherwise the entry has no detail |

One read of a vault's activity runs at a time, and its answer is given again for 2 seconds, so calls in a row don't each read the log. Entries older than the newest 2,000 of the log are not looked at, whatever `limit` says.

Not returned: what a plugin records about itself (`plugin.event.*` and every other `plugin.*` kind), commands and their results (`integration.call`), allowed connections, channels, exports, secrets asked for, shells, files linked on the Mac, the app's own record of MCP calls (`mcp.*`), refused or trusted files (`state.*`), a rule's reason or the plugin daemon that asked for it, another app's reason for an unlock, the plugin name a refused connection gave itself, labels, error text, and any kind added later until it is put in the list.

### The identity card ("Signs in as")

`~/.cv/vaults/<vault>/identity.json` (0600) records what each vault was last seen signed in as, so a client can pick the right vault and give a better reason while everything is locked. It stores **names and emails only**: the GitHub login, the Azure user plus subscription and tenant *names* (no IDs), the DigitalOcean and Linode emails, the Kubernetes context names, and the git hosts with Azure DevOps orgs. Each fact has its own `lastSeen`, and tools add `lastSeenAgo`.

- **Filled** after each unlock (the engine runs the plugins' fixed sign-in checks in the background: `gh auth status`, `az account show`, `doctl account get`, `linode-cli account view`, the same audited commands the plugin tabs run), after every sign-in check the app makes, when the cluster list is refreshed, and when the git setup changes.
- **Cleared** when a check answers "signed out" (not when it fails for another reason, such as no network), and when the plugin is removed. Destroy and Reset remove it with the vault's folder.
- The audit says `identity updated` / `identity cleared` and the plugin, never the names.
- The app shows it in each vault's Vault tab as **Signs in as**.

## The prompt

`unlock_vault` goes through the same unlock as the app's Unlock button (`unlockLocked` in `engine.go`): Touch ID on the vault's own Secure Enclave key, then the VM boots, the git hosts are sent, the active git config is written and the clusters refresh. Only the reason differs:

> credential-vault is trying to unlock vault “dev” for 10 minutes because Claude asked: “run kubectl get pods”.
> Touch ID to allow this.

macOS supplies "credential-vault is trying to" and the second line. The app can't change them, and Apple says not to repeat the app's name in the reason. So while the prompt is up, the app's menu-bar panel and Vaults window show their own line, which can lead with the client's name:

> **Claude is trying to unlock vault “dev”…**
> “run kubectl get pods”

Wording: "because Claude asked" is accurate. The vault opens for every tool on the Mac (the stand-in kubeconfig, git), not only for Claude. The words live in `src/cmd/cv/mcpwords.go` (`mcpUnlockReason`, `mcpAskingLine`, `pairReason`).

**The reason is cleaned** before it's shown or audited (`cleanReason` in `core/mcp/words.go`):

- Every character is put in one form first (Unicode NFKC), so a full-width or other compatibility letter is the plain letter.
- What shows as nothing is left out: combining and enclosing marks that did not join a letter, format characters (bidi, zero-width, variation selectors, tags) and filler characters. Control, private-use and surrogate characters, line breaks and every kind of space become one space.
- Every kind of quotation mark becomes `'`: the Unicode opening and closing quotes, single and double, low quotes, primes, backticks, corner brackets and the modifier letters that look like them. Two or more in a row become one, so two apostrophes can't read as a double quote and nothing can close ours.
- Letters must be plain Latin letters, with or without accents, and digits 0-9. **A reason with a letter or digit from any other script is refused**, not changed: a look-alike could spell prompt text. Dashes become `-`; other symbols become a space.
- Whitespace is collapsed; leading punctuation and a trailing period are trimmed; it is cut to 100 characters at a word, ending with "…".

It is then **refused before any prompt** if it contains `is trying to`, `Touch ID`, `credential-vault`, `allow this` or `asked:`, or names another paired app (that refusal names no app). A reason that is empty after cleaning is refused too: `unlock_vault` can't ask without words. The check ignores case, accents, punctuation and spacing, so `TouchID`, `touch-id` and `T o u c h I D` are the same phrase.

**Waiting:** the tool waits up to **60 s** for the approval. The 60 s covers the approval only: once the prompt is answered the timer stops, and the vault's start is not cut short by it. With no answer in that time the prompt is withdrawn (`LAContext.invalidate()`, through `cv_enclave_cancel`), and the result is `timeout`. If the client sends `notifications/cancelled` or disconnects, the prompt is withdrawn and the result is `cancelled`. If the client sent a `progressToken`, the server sends `notifications/progress` every 10 s while it waits.

**Limits** (`core/mcp/limits.go`), for each pairing on its own:

- One approval prompt at a time. While one of a pairing's requests (`unlock_vault`, with or without `extend`, or `add_temporary_rule`) waits for the person, its next one answers `busy` and shows nothing, on the same connection or another. Another pairing's request is not held up.
- Three `denied`, `timeout`, `cancelled` or `failed` results in a row pause the pairing's requests for 10 minutes: they answer `paused` with `until`, show no prompt, and the pause is audited as `mcp.paused`. Only an approval the person gave (`unlocked`, `extended`, `allowed`) starts the count again; an answer that showed no prompt (`already-open`, `already-allowed`) does not. A prompt the app withdrew counts like a no, so an app can't show prompts without end by cancelling each one. Reading, `lock_vault` (within its own limit, see the table) and `remove_temporary_rule` still work while paused. The pause is kept in memory: restarting the app ends it.
- At most 8 tool calls in progress on one connection; one more is answered with an error.
- One message is at most 1 MiB. A longer one ends the connection.
- An open vault answers `already-open` with no prompt.
- The app's own notice that a paired app is asking (the line in the menu-bar panel and the Vaults window) is shown for an unlock only once the engine has taken the request as the vault's unlock. A request that is turned away (`busy`, `already-open`) shows none, and only the request that put the notice up takes it down. A vault has one such notice at a time: a second app asking about the same vault while it is up gets `busy`.

**A vault that is already open:** the answer has `timeLeft` and, when `minutes` was given, `coversRequest`: whether the time left is enough for them. Nothing is extended. If it is not enough, the app may call again with `extend: true`, which always asks for approval ("keep vault “dev” open for 5 minutes from now because Claude asked: …"). The time counts from the approval, never shortens what is left, and is at most the vault's own window. Declined or unanswered, the vault keeps the time it had. If the vault locked before the answer, the result is `locked`. When the time left already covers the request, `extend` asks nothing.

### Client timeouts

- **Claude Code** reads `MCP_TOOL_TIMEOUT` (milliseconds) for tool calls. If an unlock times out on the client side before you touch, raise it, for example `MCP_TOOL_TIMEOUT=120000 claude`.
- **Claude Desktop:** I couldn't find an official number. Bug reports say Desktop cancels stdio tool calls at about **60 s** (the MCP TypeScript SDK's default request timeout), ignores `MCP_TOOL_TIMEOUT` and a `timeout` key in its config ([claude-code#22542](https://github.com/anthropics/claude-code/issues/22542), and a report of Desktop cutting calls at ~60 s). That's the same length as our wait. A slow touch near the end can show as an error in Desktop while the vault still opens, or the Desktop cancel withdraws the prompt. Untested. If it bites, lower `unlockWait` to about 50 s.

## Audit

The server records what paired apps do in the hash-chained audit log, with the pairing's id (`pair`) and name (`app`) on every entry. An entry about a vault that exists is in that vault's log; every other one is in the installation's log.

| Event | When | Fields |
|---|---|---|
| `mcp.connect` | `initialize` | `pair`, `app`, `client` (the app's own `clientInfo`, cleaned like a reason), `pid` (the process on the other end of the app socket, which is the launcher the app started) |
| `mcp.call` | every tool call | `pair`, `app`, `tool`, `result`: the tool's own result (`unlocked`, `denied`, `busy`, `locked`, …), `ok` for a read, or `refused` when the call was an error. `vault` when the name is not a vault that exists. No other argument is recorded: an app's reason is only in the engine's own unlock and rule entries, cleaned. The same read by the same pairing with the same result within 60 s is not recorded again: the next entry carries `repeats`. Past 30 recorded calls a minute for one pairing, the rest of that minute is one entry with `more` (their number) in the installation's log; calls that asked the person or changed a vault are always recorded |
| `mcp.refused` | a connection with a pairing code nobody has | `pid`. After 20 wrong codes, one entry a minute with `more` |
| `mcp.paused` | the third request in a row that was not approved or failed | `pair`, `app`, `until` |
| `vault.unlocked`, `vault.kept-open` | an approved unlock or extension | `for`, `reason`: the approval text, which names the app and quotes its cleaned reason |
| `approval.refused` | an unlock or extension the person declined or left unanswered | `action`, `result` |
| `rules.add`, `rules.delete` | a temporary rule added or removed | `host`, `until`, `app`, `pair`, `reason` (cleaned) |
| `vault.locked` | `lock_vault` | `cause`. The `mcp.call` entry beside it, with `tool: lock_vault`, says which app locked it |

## Threats

| | Threat | What stops it | What's left |
|---|---|---|---|
| T1 | A paired app unlocks without you | Every unlock is a fresh Touch ID on the vault's key (reuse 0) | none: this is the one rule |
| T2 | Paired app B shows up as "Claude" in the prompt | The name comes from the pairing the code maps to; there's no name argument; `clientInfo` is never used; names are unique ASCII; a reason can't contain prompt phrases or another client's name | Whoever holds Claude's code **is** Claude (T3) |
| T3 | Same-user malware reads Claude's token file and asks as Claude | You still have to touch. The app's line, the audit, `lastClientInfo` and the peer pid show it. Three requests in a row that were not approved pause the pairing, and it has only one prompt at a time. Through `get_vault_activity` it sees the reasons of that app's own unlocks, and of no other app's | Binding a pairing to the client's code signature: future work ([known-risks R7](known-risks.md)) |
| T4 | Malware edits `pairs.json` or `settings.json` to add itself or turn MCP on | Each pairing and "MCP on" carries a MAC made with a key only Touch ID unwraps; a record without a matching MAC is refused and audited. Only token hashes are stored | Before the first Touch ID after the app starts the MAC can't be checked yet: the forged pairing can read and ask, and the unlock is refused right after the touch, before the vault starts. A saved older copy can be restored ([known-risks R8](known-risks.md)) |
| T5 | The reason misleads you (bidi, newlines, fake quotes, "Touch ID to allow this") | Cleaning and refusal above; the reason is quoted as the app's words, 100 characters max | A persuasive but false reason. "The user taps on purpose" is out of scope |
| T6 | Prompt fatigue | One prompt at a time for each pairing; three no's in a row → 10 min pause | Several pairings can each show a prompt, one after the other |
| T7 | Data leaks through read tools | Allow-listed kinds and fields, in one place for every adapter; no commands, output, tokens or kubeconfig contents; out of scope looks like absent. An app's reason for an unlock is returned only to that app; a refused connection's host only when it is shaped like a host name, so the text of a malformed request from inside a vault does not reach a paired app | Account names are personal data, readable by any paired app ([known-risks R9](known-risks.md)) |
| T8 | An unlock opens the vault for everything on the Mac | The prompt says "unlock … because Claude asked", not "let Claude use"; windows are short | The stand-in model ([threat model](threat-model.md)) |
| T9 | `lock_vault` as a nuisance | Audited; Revoke. A pairing may lock 3 vaults in 10 minutes that it did not get the approval to open, then `paused` | A vault the pairing opened is always its to lock |
| T10 | The code leaks | It's never returned by a tool, so it doesn't reach a model's transcript. It's in the app's config (`~/.claude.json`) and the shell history of the add command | Whoever has it can list vaults and ask; every unlock still needs your touch. Unpair takes it back |
| T11 | Guessing tokens on the socket | 256-bit tokens. A connection with a wrong code gets one answer and is closed, after at most 64 KiB is read from it, and is audited as `mcp.refused`. A code is looked up first, and a right one is served at once, whatever came before it. After 20 wrong codes, the answer to each further wrong code waits 3 s on its own, until 10 minutes pass without a wrong one. Connections that have not had a code accepted are counted apart from paired ones: at most 32, the one that waited longest closed to make room, and each has 5 s in all to have its code accepted. The app socket serves at most 128 paired sessions and shells at once and closes an MCP connection that sends nothing for 15 minutes (the launcher connects again on the next request) | A valid code is never delayed by wrong ones. A program that floods the socket with silent connections can still crowd out another connection that has not yet sent its code |
