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
| `get_vault_activity` | `vault`, `limit` 1-50 (default 20) | Recent audit entries for the vault, filtered by an allow-list: unlocks (who asked, via, reason, window, until), locks, create and settings changes, plugin events, identity changes, refused network connections. Never commands, output, errors, repo paths or byte counts |
| `whoami` | none | The pairing's name, scope, `canUnlock`, `canLock`, `pairedAt`, and `promptSays`, the exact template of the unlock prompt |
| `unlock_vault` | `vault`, `reason` (≤ 300 characters), `minutes` (optional, 1-1440, can only shorten), `extend` (optional, default false) | `{"vault","result","until","message","kubeconfig"}` where `result` is `unlocked`, `extended`, `already-open`, `denied`, `timeout`, `cancelled`, `busy` or `paused` |
| `add_temporary_rule` | `vault`, `host` (a name, or name:port), `minutes` (1-1440), `reason` (≤ 300 characters) | `{"vault","host","result","until","message"}` where `result` is `allowed`, `already-allowed`, `locked`, `blocked`, `denied`, `timeout` or `cancelled`. Asks for approval; the rule ends by itself and its connections are closed |
| `remove_temporary_rule` | `vault`, `host` | `{"vault","host","result","message"}` where `result` is `removed`, `no-rule` or `locked`. Only rules the same pairing name asked for. No approval |
| `lock_vault` | `vault` | `{"vault","result":"locked"}` or `already-locked`. No Touch ID |

- Each schema has `additionalProperties: false`, and unknown arguments are refused. There is no `client` or `name` argument: the name always comes from the pairing the token belongs to. The vault name must match `^[a-z0-9][a-z0-9-]{0,31}$`.
- A vault that doesn't exist and one outside the pairing's scope get the same answer (`no vault "x" for Claude`). Every pairing sees every vault today; per-vault scoping is in the record (`vaults`) but not in the app yet.
- Read tools carry `readOnlyHint: true`. `unlock_vault`, `lock_vault`, `add_temporary_rule` and `remove_temporary_rule` carry `readOnlyHint: false, destructiveHint: false, idempotentHint: true`.
- **Not exposed:** running commands, shells, reading credentials or kubeconfig contents, sign-ins, any setting (window, size, permanent rules, git, plugins), create, destroy, recover, reset.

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

**The reason is cleaned** before it's shown or audited: control, format (bidi, zero-width), private-use and surrogate characters and line breaks become spaces; double quotes of any kind become `'`, so it can't close ours; whitespace is collapsed; leading punctuation and a trailing period are trimmed; it is cut to 100 characters at a word, ending with "…". It is **refused before any prompt** if it contains `is trying to`, `Touch ID`, `credential-vault`, `allow this` or `asked:`, or names another paired client.

**Waiting:** the tool waits up to **60 s** (`unlockWait` in `mcp.go`) for a touch. Then the prompt is withdrawn (`LAContext.invalidate()`, through `cv_enclave_cancel`), and the result is `timeout`. If the client sends `notifications/cancelled` or disconnects, the prompt is withdrawn and the result is `cancelled`. If the client sent a `progressToken`, the server sends `notifications/progress` every 10 s while it waits.

**Limits:** one MCP prompt at a time (`busy`). Three `denied` or `timeout` results in a row pause that client's unlock requests for 10 minutes (`paused`, no prompt, audited as `mcp.paused`). An open vault answers `already-open` with no prompt.

**A vault that is already open:** the answer has `timeLeft` and, when `minutes` was given, `coversRequest`: whether the time left is enough for them. Nothing is extended. If it is not enough, the app may call again with `extend: true`, which always asks for approval ("keep vault “dev” open for 5 minutes from now because Claude asked: …"). The time counts from the approval, never shortens what is left, and is at most the vault's own window. Declined or unanswered, the vault keeps the time it had. If the vault locked before the answer, the result is `locked`. When the time left already covers the request, `extend` asks nothing.

### Client timeouts

- **Claude Code** reads `MCP_TOOL_TIMEOUT` (milliseconds) for tool calls. If an unlock times out on the client side before you touch, raise it, for example `MCP_TOOL_TIMEOUT=120000 claude`.
- **Claude Desktop:** I couldn't find an official number. Bug reports say Desktop cancels stdio tool calls at about **60 s** (the MCP TypeScript SDK's default request timeout), ignores `MCP_TOOL_TIMEOUT` and a `timeout` key in its config ([claude-code#22542](https://github.com/anthropics/claude-code/issues/22542), and a report of Desktop cutting calls at ~60 s). That's the same length as our wait. A slow touch near the end can show as an error in Desktop while the vault still opens, or the Desktop cancel withdraws the prompt. Untested. If it bites, lower `unlockWait` to about 50 s.

## Audit

Every call is in the hash-chained `~/.cv/audit.log`, actor `agent:<paired name>`:

| Event | When | Detail |
|---|---|---|
| `mcp.pair` (actor `you`) | pairing; `denied` without a touch | client, pair id, key fingerprint, what it may do |
| `mcp.revoke` (actor `you`) | Revoke | client, pair id |
| `mcp.connect` | `initialize` | pair id, the client's own `clientInfo`, peer pid |
| `mcp.call` | each read tool, and refused unlock/lock calls | tool, vault; `refused` with the reason. Repeats of the same read by the same client within 60 s are merged: the next entry carries `repeats` |
| `mcp.refused` (actor `unknown`) | unknown token | peer pid |
| `vault.unlock` | every unlock ask | `asked by`, `pair`, `via: mcp`, `reason` (cleaned), `window`, `until`; result `ok`, `denied`, `withdrawn` (timeout or cancel) or `error` (refused before a prompt) |
| `vault.lock` | `lock_vault` | `locked by Claude (MCP); vault powered off` |
| `mcp.paused` | the third failure in a row | until |

## Threats

| | Threat | What stops it | What's left |
|---|---|---|---|
| T1 | A paired app unlocks without you | Every unlock is a fresh Touch ID on the vault's key (reuse 0) | none: this is the one rule |
| T2 | Paired app B shows up as "Claude" in the prompt | The name comes from the pairing the code maps to; there's no name argument; `clientInfo` is never used; names are unique ASCII; a reason can't contain prompt phrases or another client's name | Whoever holds Claude's code **is** Claude (T3) |
| T3 | Same-user malware reads Claude's token file and asks as Claude | You still have to touch. The app's line, the audit, `lastClientInfo` and the peer pid show it. Three denials pause the client, and only one prompt shows at a time | Binding a pairing to the client's code signature: future work ([known-risks R7](known-risks.md)) |
| T4 | Malware edits `pairs.json` or `settings.json` to add itself or turn MCP on | Each pairing and "MCP on" carries a MAC made with a key only Touch ID unwraps; a record without a matching MAC is refused and audited. Only token hashes are stored | Before the first Touch ID after the app starts the MAC can't be checked yet: the forged pairing can read and ask, and the unlock is refused right after the touch, before the vault starts. A saved older copy can be restored ([known-risks R8](known-risks.md)) |
| T5 | The reason misleads you (bidi, newlines, fake quotes, "Touch ID to allow this") | Cleaning and refusal above; the reason is quoted as the app's words, 100 characters max | A persuasive but false reason. "The user taps on purpose" is out of scope |
| T6 | Prompt fatigue | One prompt at a time; three no's → 10 min pause | |
| T7 | Data leaks through read tools | Allow-listed fields; no commands, output, tokens or kubeconfig contents; out of scope looks like absent | Account names are personal data, readable by any paired app ([known-risks R9](known-risks.md)) |
| T8 | An unlock opens the vault for everything on the Mac | The prompt says "unlock … because Claude asked", not "let Claude use"; windows are short | The stand-in model ([threat model](threat-model.md)) |
| T9 | `lock_vault` as a nuisance | Audited; Revoke | |
| T10 | The code leaks | It's never returned by a tool, so it doesn't reach a model's transcript. It's in the app's config (`~/.claude.json`) and the shell history of the add command | Whoever has it can list vaults and ask; every unlock still needs your touch. Unpair takes it back |
| T11 | Guessing tokens on the socket | 256-bit tokens; after 20 wrong ones, one try per 3 s | |
