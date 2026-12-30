# rules

Network allowlist for each vault. A rule is a host and port, or a `*.domain` wildcard and a port, plus the plugins that listed it or asked for it. The egress proxy asks `Allowed` before a daemon connects. This package does not open connections.

Four kinds, matching the rules screen:

| Kind | Where it comes from | When it is approved |
| --- | --- | --- |
| `fixed` | A static manifest line with no variable | At install, by the installer |
| `variable` | A static line filled from a variable, such as git hosts | At install, and again on each change |
| `asked` | `askHost` from a plugin with `networkRules.dynamic` | Touch ID, one host at a time |
| `manual` | `Add`: the person, or a paired app the person approves. No plugin | Touch ID, one host at a time |

The screen calls `variable` "your value" and `manual` "yours". `Blocked` is a separate flag. While it is set, `How` reads as a block ("You blocked it, …") and the screen shows the blocked badge in place of the kind.

A manual rule can have an end (`ExpiresAt`), up to `MaxManualTTL` after its approval. At the end it allows nothing: every read of the file leaves an expired claim out, so no timer has to run for new connections to be refused. `Expire` cleans the file, records the end and returns when the next rule ends; the engine calls it at least every 30 seconds while the vault is open, then rechecks live connections. `Expire` never prompts.

A plugin's rules are not deleted one at a time; `Remove` deletes manual rules only. Block refuses a host. Unblock asks for Touch ID. Fixed and variable rules for a plugin disappear when that plugin is removed, or when a variable change no longer lists them. An asked rule stays after the plugin is removed, so installing it again does not ask a second time.

```bash
go test -race -count=1 -tags fakes ./core/rules/...
```

Tests that use the Touch ID fake are built with `-tags fakes`. `Match` is tested without that tag. This package does not import `core/fakes`.

## API

```go
s, err := rules.Open(dir, approver, func(vault string) (*audit.Log, error) {
    return logs[vault], nil
}, rules.WithClock(now))

err = s.ApplyInstall("prod", manifest, map[string][]string{
    "hosts": {"github.com", "gitlab.example.com"},
})

rule, err := s.Ask(ctx, "prod", "kubernetes", "kubed", "aks.example.com", "Allow cluster aks")
rule, err = s.Add(ctx, "prod", rules.AddRequest{Host: "kv.example.com", For: 30 * time.Minute})
err = s.Remove("prod", "kv.example.com:443")
err = s.Block("prod", "github.com:443")
err = s.Unblock(ctx, "prod", "github.com:443")
err = s.SetVariable(ctx, "prod", "git", "hosts", []string{"gitlab.example.com"})
err = s.RemovePlugin("prod", "git")

d, err := s.Allowed("prod", "git", "proxy", "github.com", 443)
list, err := s.List("prod")

rules.Match("*.example.com:443", "a.b.example.com", 443) // true
```

`Open` creates `dir` at mode `0700`. Each vault is `<dir>/<vault>.json` at mode `0600`, replaced by a temp file, fsync, and rename. A vault with no file yet lists as empty.

`ApplyInstall` expands `networkRules.static` with `manifest.ExpandStaticRules`. A template that uses a declared variable becomes `variable`. Anything else, including `{{plugin}}`, becomes `fixed`. It does not prompt. The installer already did. Installing a plugin that is already present returns `ErrInstalled`.

`Ask` is only for a plugin whose manifest sets `networkRules.dynamic`. Otherwise it returns `ErrNotDynamic` and does not prompt. `host` is a concrete name or `name:port`. A missing port means 443. A wildcard or an IP returns an error and does not prompt. A destination that matches a blocked rule returns `ErrBlocked` and does not prompt. A destination the plugin may already reach returns that rule and does not prompt. A rule lets every daemon in the vault connect, so the Touch ID sentence says what the vault may reach and who asked: `Allow vault <vault> to reach <host:port>, asked by <plugin name>. <plugin name> says: "<reason>"`. The reason is the plugin's own text: quote marks are taken out of it, and it is cut short when the sentence would be too long.

`Add` takes a name, `name:port` or `*.domain:port`, and a time limit in whole minutes (zero is until removed). A request with `App` set must have a time limit and one exact host. A host already allowed for as long, or longer, returns that rule and does not prompt. A host a blocked rule covers returns `ErrBlocked` and does not prompt. The sentence is `Allow vault <vault> to reach <host:port> for <time>`, then `<app> asked: “<reason>”` for an app. `Remove` does not prompt; a rule only plugins claim is `ErrNotManual`, a blocked one is `ErrBlocked`.

`Block` takes the rule's own `host:port`, not a destination that merely matches a wildcard. It does not prompt. Blocking a rule that is already blocked does nothing. `Unblock` prompts. A rule that is not blocked returns `ErrNotBlocked` without a prompt.

`SetVariable` checks the new values with `ExpandStaticRules` before the prompt. The sentence names every host the plugin gains or drops. The same value list, in the same order, returns without a prompt. Cancel, timeout, and an unavailable sensor return `ErrNotApproved` and leave the vault as it was.

`Allowed` returns a `Decision`. A bad vault, plugin id, daemon id, host, or port is an error. "Not installed", "daemon is not part of this plugin", an IP, a block, and "no matching rule" are decisions with `Allow` false. `Rule` is set when a rule decided the answer.

`List` returns a copy, sorted by host.

Sentinels, wrapped with context: `ErrNotApproved`, `ErrNotDynamic`, `ErrBlocked`, `ErrNotInstalled`, `ErrInstalled`, `ErrNoRule`, `ErrNotBlocked`, `ErrIP`, `ErrConflict`, `ErrUnknownDaemon`, `ErrNotManual`.

Every change appends one audit record before the call returns. If the append fails, the rules file is restored to the bytes it had before the call. Kinds:

| Kind | When |
| --- | --- |
| `rules.install` | `ApplyInstall` |
| `rules.ask` | An ask was approved and stored |
| `rules.block` | A rule became blocked |
| `rules.unblock` | A block was cleared |
| `rules.variable` | A variable was saved |
| `rules.remove` | A plugin was removed |
| `rules.add` | A manual rule was approved and stored, with its end and the app that asked |
| `rules.delete` | A manual rule was removed |
| `rules.expire` | A manual rule's time was up. Written by the next change to the file |

`LogFunc` must return the same `*audit.Log` for a vault for as long as the store uses it. Two logs on one directory are not safe.

A `Store` is safe for concurrent callers. Ask, Unblock, and SetVariable drop the lock while Touch ID is up. A callback may call `List`, `Allowed`, `Block`, `ApplyInstall`, or `RemovePlugin`. It must not call `Ask`, `Unblock`, or `SetVariable`, because those prompt again.

## Matching

`Match` compares a rule (`host:port` or `*.domain:port`) with a destination host and port.

- Exact `host:port`, or `*.domain:port`.
- Case-insensitive.
- `*.domain` matches one or more labels under `domain`. `*.example.com` matches `a.example.com` and `a.b.example.com`. It does not match `example.com`.
- The port must be the same. There is no `host:*`.
- An IP destination never matches a name rule. `ErrIP` refuses an IP in a static rule, a variable value, or an ask. Besides `net.ParseIP`, that includes a short address (`127.1`), an octal octet (`0177.0.0.1`, `10.0.0.010`), extra numeric labels (`1.2.3.4.5`), a `0x` hex label, and any host or wildcard suffix whose last label is only digits (`*.1.2.3`). The manifest check does not catch these.
- Two plugins are the exception: `AskAddresses` takes exact IPv4 addresses, for an `AddressPlugin` (`kevaso`, `kevaso-admin`), whose clusters are reached by address and pin their own CA. The engine calls it only for the official plugins of those ids. Each of the two asks for itself, also for an address or a name the other has a rule for, so signing out of one leaves the rule to the other. `ShareAddresses` gives one of them a claim on hosts the other asked for, without a prompt: the engine calls it after "Sign in with Kevaso Admin" was approved, and it opens nothing new. `AllowAddresses` writes the rules for hosts that an approval of the engine's own has named (Kevaso Admin's sign-in over SSH). Such a rule is one address in plain dotted form and one port; it matches nothing else, and loopback, link-local and multicast are refused. A rules file with an address rule from any other source does not load (`address.go`).

`Allowed` walks matches from most specific to least. An exact name beats every wildcard. A longer wildcard beats a shorter one. A blocked rule denies, even if a less specific rule would allow the plugin. A more specific allow beats a broader block: blocking `*.example.com:443` does not block a separate unblocked rule for `a.example.com:443`. Plugins define rules; the vault applies them: a rule lets every daemon of every plugin in the vault connect, whichever plugin listed or asked for it (plugins in one vault trust each other; the vault is the boundary). A block applies to every plugin. An asked rule that outlives its plugin allows nobody until a plugin that claims it is installed again.

Rules are defined by plugins, not by daemons. `Allowed` checks that the daemon is one the calling plugin declared, then applies the vault's rules. Kubernetes, for example, declares no hosts: Azure CLI, DigitalOcean and Linode bring their API hosts and the cluster addresses they ask for, and kubectl and kubed use them. The daemon name is the label the egress proxy presents.

When several plugins claim one host, `Kind` is `fixed` if any claim is fixed, otherwise `variable` if any claim is variable, otherwise `asked` if any claim is asked, otherwise `manual`. `Plugins` holds plugin ids, sorted. The screen's "For" column is those plugins' display names. `github.com:443` claimed by GitHub CLI (fixed) and Git (a hosts value) is one rule, kind `fixed`, how "At install".

## On disk

The manifest object below is shortened. The file stores the whole manifest.

```json
{
  "version": 1,
  "vault": "prod",
  "plugins": {
    "git": {
      "variables": {"hosts": ["github.com"]},
      "manifest": { "manifest": 1, "id": "git" }
    }
  },
  "rules": [
    {
      "host": "github.com:443",
      "vault": "prod",
      "kind": "fixed",
      "how": "At install",
      "blocked": false,
      "addedAt": "2026-12-19T00:51:00Z",
      "sources": [
        {"plugin": "github-cli", "kind": "fixed", "how": "At install"}
      ]
    }
  ]
}
```

`manifest` is the plugin manifest stored so a later `SetVariable` can call `ExpandStaticRules`. `sources` is one claim per plugin, plus at most one `manual` claim with no plugin. `kind` and `how` on the rule are derived from the claims, except while the rule is blocked and has no claims left: then they keep the last values, and `List` still shows the block sentence. `How` in the file is the unblocked text. `List` replaces it with "You blocked it, …" when `blocked` is set.

Times in `How` use `2 Jan 2006 15:04 UTC`. `AddedAt` is RFC3339 UTC.

A file whose fixed and variable claims are not exactly what the stored manifests expand to is rejected. Asked and manual claims are not re-derived. Version must be 1. Unknown JSON fields are rejected.

## Decisions

- The installer prompts for install. `ApplyInstall` records the result and does not prompt again.
- A variable change can add and remove rules. The manifest spec says the prompt shows the hosts it adds and removes. "Rules are never removed" means there is no delete button. Block is how a person refuses a host without uninstalling the plugin.
- A blocked host is kept when a variable stops listing it and when the last plugin is removed. Putting the host back does not clear the block. Unblock is the only way.
- Asked rules survive `RemovePlugin`. The screen's reason for not deleting rules is that the plugin would only ask again.
- One rule per canonical host per vault. Blocking it blocks every plugin that uses it.
- `*.domain` matches one or more labels. The previous app's `*.domain` matched a single label and `**.domain` matched more. Manifests only have `*.domain`, and that form is the wider one here.
- Ask without a port uses 443, which is what a Kubernetes API address without a port meant before.
- The lock is not held during Touch ID, so a prompt cannot stall `List`. If the variable's added and removed hosts change while the prompt is up, `SetVariable` returns `ErrConflict` and writes nothing. If the plugin disappears, the call returns `ErrNotInstalled`. If an ask's host becomes blocked during the prompt, the block wins.
- Approval text that does not fit the biometric limit (300 characters, no control characters) is refused before the prompt. Nothing is changed. The sentence is not truncated, because a cut sentence can hide a host.
- No third-party modules. Host checks follow `spec/manifest` (DNS name, `*.domain` with a dot in the domain, port `1..65535`, no leading zero) and also refuse the numeric shapes `net.ParseIP` misses.

## Open issues

- The rules file is not anchored outside itself. A rewrite that changes a manifest and its rules together, or that inserts an asked host, still loads. The audit log is the record of what was approved. Detecting a rewritten log is a separate problem, noted on `core/audit`.
- Asked rules remember the plugin id after removal. `Allowed` denies them until the plugin is installed again, because the daemon is gone. `List` still shows the plugin id.
- Two processes must not share a directory. There is no file lock.
- Rules are not split per daemon. A plugin's daemons all share its hosts.
- `Allowed` trusts the caller to name the daemon that is actually connecting. It checks that the name is one the plugin declared.
- `{{vault}}` in a static rule cannot be filled. `ExpandStaticRules` has no vault argument, so install fails for that template.
- A wildcard of a public suffix such as `*.co.uk` is accepted, as it is in the manifest package.
- Reordering a variable's values is a change and prompts, even when the set of hosts is the same.
- Display names are not on `Rule`. `Plugins` holds ids. The UI maps them to manifest names.
- JSON duplicate keys are not rejected. `encoding/json` keeps the last one.
