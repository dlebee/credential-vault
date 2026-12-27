# mcp

The MCP server AI apps (Claude Code, Claude Desktop, Cursor) use to see vaults and ask to unlock one. It never returns credentials, tokens or command output.

The released Claude Desktop extension is not rewritten. It still:

- reads the helper path from `<root>/run/helper`
- runs `mcp --token-file <root>/mcp/claude-desktop.token`
- speaks JSON-RPC 2.0 over stdio, with the same protocol-version negotiation as the previous server
- calls the same tools, with the same input schemas: `list_vaults`, `describe_vault`, `unlock_vault`, `lock_vault`, `whoami`, `get_vault_activity`

It also serves two tools the previous server did not have, `add_temporary_rule` and `remove_temporary_rule`.

```bash
go vet ./core/mcp/...
go test -race -count=1 -tags fakes ./core/mcp/...
```

## API

```go
pairs, err := mcp.OpenPairings(mcp.PairingsConfig{
    Root:     root, // ~/.cv
    Approver: approver,
    Clock:    clock, // nil uses mcp.WallClock
})

err = pairs.SetEnabled(ctx, true)          // Touch ID
paired, err := pairs.Pair(ctx, "Cursor")   // Touch ID; code shown once
list, err := pairs.List()
err = pairs.Unpair(paired.Pair.ID)
err = pairs.UnpairName("Cursor")           // display name, case-insensitive
err = pairs.SetEnabled(ctx, false)         // no Touch ID
err = pairs.SetShowVaultNames(false)

srv := mcp.NewServer(engine, pairs)
code, err := mcp.ReadTokenFile(path)
err = srv.Serve(ctx, stdin, stdout, code)
err = srv.ServePeer(ctx, conn, conn, code, mcp.Peer{PID: pid}) // a transport that knows the peer

shown := mcp.FilterActivity(entries, limit, caller) // what get_vault_activity may return to that pairing
```

`Engine` is the slice of the vault engine the tools need: list vaults with state and what each reaches (account names, Kubernetes contexts, git hosts), describe, unlock with the paired app name and a reason, lock, an activity summary, and `Audit`, which writes one entry to a vault's audit log or the installation's. `core/engine` is expected to satisfy it. Unlock receives the paired app name from the pairing record the connection authenticated with, and the Touch ID sentence, which names that app and quotes its reason. The adapter must take the banner name from that paired name, never by parsing the reason.

`WriteHelper` writes the helper path the extension reads. `DesktopTokenFile` is the Claude Desktop pairing file. `ParseTokenFile` reads `--token-file`.

## Pairing and the switch

MCP starts off. While it is off, every call is refused with a clear message and `Pair` refuses to create a pairing. Turning it on asks Touch ID through the approver. Turning it off does not.

Pairing asks Touch ID, writes the code to `<root>/mcp/<slug>.token` (0600), and stores only the SHA-256 in `pairs.json` (0600). Lookup hashes the presented code and compares every stored hash with `subtle.ConstantTimeCompare`. Last used is updated at most once a minute.

The setting "Let paired apps see vault names" defaults on. When it is off, `list_vaults` returns only `open` or `locked`, and tools that take a vault name are refused.

## Decisions

- Stdio is newline-delimited JSON-RPC 2.0, matching the previous helper. Protocol versions offered: 2025-11-25, 2025-06-18, 2025-03-26, 2024-11-05. An unknown asked version answers 2025-06-18.
- The pairing code is a `--token-file` argument, not an MCP message, so it never enters a model's transcript. The helper process is started by the app; this package reads the file and serves stdio.
- Tool names, descriptions, annotations and input schemas are copied from `src/cmd/cv/mcp.go`. A test compares our list to that file; tools added since are listed in the test.
- Unlock builds `unlock vault “<name>” for <window> because <paired app> asked: “<reason>”` and passes that sentence to `Engine.Unlock`. The engine (or a test fake) shows it on the approver. The client's reason is cleaned and refused if it looks like prompt text.
- Cleaning a reason (`cleanReason`, which is `core/promptwords.Clean`, shared with the rule and install prompts): NFKC, nothing invisible, every kind of quotation mark one apostrophe, plain Latin letters and digits only. A letter from another script refuses the reason instead of being changed. The phrase check (`reasonProblem`) ignores case, accents, punctuation and spacing.
- `get_vault_activity` returns only the audit kinds and fields in `activityKinds`. Adapters read the audit log and return `FilterActivity` of it, so the list is in one place. A kind that is not listed is never returned; what a plugin records about itself is never listed. An unlock says which paired app asked (`asked_by`); that app's words are returned only to the pairing whose own `unlock_vault` call the log records for it. A refused connection shows its host only for a proper request to something with the shape of a host name, and never the plugin name the connection gave itself. One activity read runs at a time and its answer is reused for 2 s; the adapters still read the whole log for each read.
- A connection is admitted once, before anything is served. With MCP off or a code nobody has, the first request is answered with the reason and `ServePeer` returns; at most 64 KiB is read. The code is looked up first: a right one is served at once. After 20 wrong codes the answer to each further wrong one waits 3 s, each on its own, and the log gets one `mcp.refused` entry a minute. A stream with an `Admitted()` method is told when its code was accepted (the app socket gives every other connection a few seconds).
- One approval prompt at a time for each pairing (`busy`), a 10-minute pause after three requests in a row that were refused, unanswered, withdrawn or failed (`paused`), at most 8 tool calls in progress on a connection, and 1 MiB a message. Only an approval the user gave starts the count again: an answer without a prompt (`already-allowed`, `already-open`) does not. The 60 s wait is for the user's answer: an adapter's `Unlock` calls `ApprovalAnswered(ctx)` when the prompt is gone, and the vault starting is not cut short. An unlock that fails for a reason without a result of its own is `failed`, with a fixed sentence. `lock_vault` is free for a vault the pairing got the approval to open; of the others it may lock 3 in 10 minutes. The state is in memory, in the `Server`.
- The server audits through `Engine.Audit`: `mcp.connect`, `mcp.call`, `mcp.refused` and `mcp.paused`, each with the pairing's id and name. It records the tool, the vault and the result, never another argument. Repeats of the same read within a minute are one entry; beyond 30 recorded calls a minute for one pairing the rest is one entry with `more`, in the installation's log. Calls that asked the user or changed a vault are always recorded.
- `add_temporary_rule` needs an open vault, a time limit and one exact host. The rule store writes the prompt from the request, so the app's words are always quoted as the app's. `remove_temporary_rule` removes only a rule that the same pairing asked for, by pairing id, without approval. An app cannot touch any other rule, or block or unblock one.
- Pairing asks Touch ID, matching the approved Paired apps screen. The previous app paired without a prompt.
- HTTP on localhost is not in this package. The released Desktop extension uses stdio.
- No socket between helper and app yet. The rewrite plan puts that in the macOS app; this package is the stdio server the helper speaks.
- Reveal asks Touch ID and returns a pairing's code for the MCP tab to show on that app's row. A pairing code may reach the app's own page (the recovery code never does): it can only ask to unlock, and every unlock needs Touch ID naming the app.
- `UnpairName` exists so the UI can unpair by the name `mcp.state` lists. Matching is case-insensitive. No Touch ID.
- The pairing code is shown only in a native sheet. The bridge never returns it.

## Open issues

- `core/engine` does not yet implement `mcp.Engine`. ListVaults there has no reach fields; Activity is the egress snapshot, not the audit summary.
- Vault unlock windows in `core/vaults` are 1, 2, 3, 4, 5, 7, 10, 15, 20, 25 and 30 minutes, 1h, 90m and 2h (`vaults.AllowedUnlock`). The `minutes` argument can still ask for any shorter value from 1 to 1440, as the old schema did. The engine adapter has to clamp or refuse a window vaults will not open.
- The helper binary (`mcp --token-file`) is wired by the macOS app, which also writes `<root>/run/helper`.
- `notifications/progress` while waiting is in the previous server and not here yet.
- A person's own Unlock press on a vault is ignored while an app's unlock prompt for it is up: the engine treats it as a second press of the same unlock.
- `lock_vault` is recorded by the engine as `vault.locked` with cause `user`. The `mcp.call` entry beside it names the app.
- Pairing and unpairing are not audited.
