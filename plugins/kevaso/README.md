# Kevaso plugin

First-party plugin. Signs in to Kevaso clusters the way `kvo login` does, keeps the sign-ins in the vault, and lets kvo use them: the one it brings for the vault's shell, and the one on your computer.

## Layout

```
plugins/kevaso/
├── cvplugin.yaml
├── Makefile
├── wasm/        plugin.wasm (Go, wasip1, Extism ABI)
├── kvod/        daemon; its code is guest/kvod, shared with Kevaso Admin
└── dist/        release folder, gitignored
```

## The tab

One table has a row for each cluster: its name, its address, the user, the role and the status. The role is known when Kevaso Admin made the invite ("–" otherwise). Status is Signed in, Sign in again (it has ended), Not reachable, or Problem. Select a row for what belongs to that cluster: **Sign out**, **Sign in again…** under the same name, what is wrong, and the `kvo ctx` line. The switch for kvo is for all clusters of the vault.

**Add a cluster…** opens one form: with Kevaso Admin when it can make the invite, and with an invite of your administrator's otherwise, or when you choose **Use an invite instead**.

## Sign-in

An administrator runs `kvo users invite NAME` and sends you two things: a `kvo login SERVER --ca sha256:…` line and a one-time code.

1. Paste the line in the tab. The app asks for approval of the addresses in it.
2. The app's own prompt takes the code and hands it to the daemon. The plugin on your computer (`plugin.wasm`) never sees it.
3. The daemon gets the cluster's CA and takes it only when it is the one with that fingerprint. Then it signs in (authorization code with PKCE, as kvo does). There is no browser: kvo's sign-in page asks for the code and nothing else.

From then on the daemon trusts that one CA for the cluster, over TLS 1.3, and nothing else: not the system's CAs, and no other cluster's. A vault can hold 32 clusters, each with up to 8 control planes.

The tokens are in `CV_DATA_DIR/clusters/NAME.json` (0600) on the vault's disk, never in a view, a log or an audit field. An access token is good for minutes and is renewed when it is needed. Each renewal replaces both tokens.

**With Kevaso Admin.** When the [Kevaso Admin](../kevaso-admin/README.md) plugin is in the same vault and signed in, the form for a cluster is this one, and the login line is the second choice. Nothing has to be typed: the menu has the clusters you are not signed in to here, the user is `vault-`, the vault's name and four random characters (a cluster keeps the users of earlier sign-ins, with their role), and the role is `viewer`. You can change the name, and the role to `editor` or administrator (Kevaso's own role `cluster-admin`); the user gets it in every namespace. The app asks once, naming both plugins, the cluster, the user and the role. Then Kevaso Admin makes the invite and this plugin signs in with it, inside the vault: nobody sees the code. How it works is in [its README](../kevaso-admin/README.md#an-invite-for-the-kevaso-plugin). A cluster this plugin is signed in to already is refused: sign out of it first. Without Kevaso Admin the tab does not mention it.

**Administrators.** An invite for a cluster administrator (the group `kevaso:cluster-admins`, or anyone who may create invites, join tokens or cluster role bindings) that somebody sends you is not taken: the sign-in is ended at once and nothing is kept. To have kvo as an administrator, for example for `kvo get hosts`, add the cluster with Kevaso Admin and choose that role. kvo can then do anything in the cluster while the vault is open: in the vault's shell, and on your computer while the switch is on, which its approval says. Unlike the one for kvoadm, that switch stays on when the vault locks (R24 in [docs/known-risks.md](../../docs/known-risks.md)). When a plain user is made one later, the tab says so.

**Sign out** ends the sign-in at the cluster, removes it from the vault, closes the address when no other cluster of the vault uses it, and takes the context away. When the cluster cannot be reached, the vault's copy goes anyway and the tab says that the cluster was not told. Removing the plugin does the same for every cluster.

## Addresses

A Kevaso cluster is often reached by an IP address, at home or in an office. No other plugin can have a rule for one. For this plugin, when it is the official one, the app takes exact IPv4 addresses with a port (`core/rules/address.go`). They are named in the approval like any host, and a connection to one must carry no other name. Loopback, link-local and multicast addresses are refused, and so is IPv6. A DNS name that leads to a private address is refused, as for every plugin: use the address.

## kvo on the computer

**Use these sign-ins for kvo in Terminal** (off by default, asks for approval) gives kvo a proxied context for each cluster. A proxied context has no credential, only the socket of a program that holds the sign-in (Kevaso's ADR 0016). They are in a file of their own, `~/.kevaso/config.d/credential-vault-VAULT-kevaso.yaml`, which kvo reads next to its config:

```yaml
contexts:
    work/home:                                                  # vault/cluster
        proxy:
            socket: /Users/you/.cv/sockets/work/kevaso/kvo.sock # the vault's kvo channel
            cluster: home
```

Choose one with `kvo ctx work/home`. Your own config is not touched, and the current context stays what it was. Several vaults can be on at once. The contexts follow the vault's clusters while the switch is on, which the approval says. Switching off, signing out of the last cluster, removing the plugin or removing the vault deletes the file (`core/engine/kevasohookup.go`).

Whether the switch is on is the app's to say. Its record carries a MAC, so one that another program wrote reads as off, and the app itself tells the daemon: `plugin.wasm` cannot. Switching off reaches the daemon first, whatever happens to the files.

The socket is in a folder that only your user can open. There is no port and no certificate: a port would be open to every account of the computer. What the daemon does with a request (`guest/kvod/proxy.go`):

| Request | Answer |
|---|---|
| `/clusters/NAME/apis…`, `…/auth/whoami`, `…/auth/can-i`, `…/healthz` | goes to that cluster with its access token |
| any other path: `/renew` (signs a certificate for whoever is signed in), `/oidc/`, `/admin/`, `/enroll`, `/agent/` | `ProxyRefused`, not sent |
| a path with dot steps, empty parts, backslashes or an encoded slash | `ProxyRefused`, not sent |
| a method other than `GET`, `HEAD`, `POST`, `PUT`, `PATCH`, `DELETE` | `ProxyRefused`, not sent |
| an upgrade to `kevaso-exec` on a silo's `exec`, `ssh` or `files` | passed through as it is |
| any other upgrade | `ProxyRefused`, not sent |
| while the switch is off | `ProxyOff` |
| a cluster this vault is not signed in to | `ProxyUnknownCluster` |
| the sign-in has ended | `ProxySignedOut` |
| the cluster cannot be reached, or its answer is refused | `ProxyUnreachable` |
| while the vault is locked | `ProxyLocked`, from the app itself |

The vault's own answers carry the reason in the header `Kevaso-Proxy-Answer` too, which is taken off whatever comes from a cluster. kvo prints the message that comes with these, for example "vault work is locked".

The caller's `Authorization`, `Proxy-Authorization` and `Cookie` headers are dropped. A redirect from the cluster is refused. Watches and streams end when the switch goes off, on a sign-out, and when the vault locks.

An answer that holds one of the vault's tokens does not reach the computer: in a header it is refused, and in a body the answer breaks off before the token. What looks like the start of any token waits for the bytes after it, whatever the vault's own tokens are, so how an answer arrives says nothing about them. A stream of exec, ssh or cp is not read.

Limits:

- It needs a kvo that knows proxied contexts: Kevaso v0.1.0-rc.30 or later. An older one does not see them.
- kvo looks for `config.d` next to its config. With `KVO_CONFIG` set to a file somewhere else it does not see the vault's contexts.
- `kvo users`, `kvo login` and `kvo plugin token` do not work with a proxied context, and neither does `kvoadm`, whatever the role is (see [Kevaso Admin](../kevaso-admin/README.md)).
- macOS may ask once whether Credential Vault may find devices on your local network. The app needs that for a cluster there.
- What your user may create passes, a token for a service account among it (`…/serviceaccounts/NAME/token`, good for up to 90 days). It works without the vault and stays after a sign-out (R21 in [docs/known-risks.md](../../docs/known-risks.md)).
- While the app asks for the invite code, any program running as you could send one of its own first. The tab shows which user the vault is signed in as.
- Any program running as you can use the contexts while the vault is open and the switch is on, as with git, kubectl, gh and az.

## kvo in the vault's shell

The plugin brings kvo, from Kevaso's own releases, and it is ready in the vault's shell after the sign-in: `kvo get silos`, `kvo exec`, `kvo ssh`, `kvo cp`, `kvo watch`. It has a context for each cluster of the vault, under the cluster's plain name. The current one is the only cluster, or the one you chose with `kvo ctx NAME`.

The switch in the tab has no say here: it is for the programs of your computer. This kvo takes the same way as the one there, with a socket of its own inside the vault. The daemon adds the sign-in and refuses what the table above refuses, so neither the shell nor kvo's files hold a token. The daemon writes the contexts in `~/.kevaso/config.d/credential-vault.yaml` of the vault's home, and the current one in `config.yaml` when none is chosen or the chosen one is gone.

- While the vault is open, whatever runs in it can use the socket: the shell, and the daemons and tools of its other plugins. They are all root there (R12 in [docs/known-risks.md](../../docs/known-risks.md)). It is the same with gh and kubectl in the shell.
- `kvo login` in the shell is a sign-in of kvo's own, which the vault does not know: its tokens are in the vault's home, the shell can read them, and the tab does not show it. kvo refuses it for a name that the vault has a context for. Removing the plugin deletes those tokens too.
- The version is `>=0.1.0-rc.31 <0.2`: the first with proxied contexts, the later pre-releases of 0.1.0, and 0.1.x. The newest one is taken when the plugin is added or updated, and stays until the next update.
- A vault that had the plugin before it brought kvo gets it with **Check for updates**. The approval names the new tool.

## Daemon protocol (control)

Newline-delimited JSON-RPC 2.0 on `CV_CONTROL_SOCKET`. The invite code comes on the `secret` channel, and only after `prepare`.

| Method | Result |
|---|---|
| `status` | `{clusters: [{name, user, servers, admin, role, ended, error}], busy, error, link}`; `link` is the `id` of the last `signInWith` that is over; asks the clusters at most every 5 minutes |
| `refresh` | status, then a `refreshDone` notification |
| `prepare` | params `{line, name}`; `{name, servers}`. The next invite code is for this one; a `signInDone` notification follows |
| `forget` | status; no invite code is waited for any more |
| `signOut` | params `{name}`; `{told}`: whether the cluster could be told |
| `macSwitch` | params `{on}`; from the app only |
| `signInWith` | params `{id, name, servers, ca, user, role}`; status, then a `signInDone` notification. Signs in with the invite the app granted as `id`; from the app only |
| `uninstall` | `{signedOut}` |

## Tests

```
go test -race -tags fakes ./guest/kvod
cd plugins/kevaso && go test -race -tags fakes ./...
```

The cluster is `core/fakes/kevaso`. `CV_KVO=<path to a kvo with proxied contexts>` also runs the real kvo against it, here and in `itest/vm` `TestHostKvoThroughVault` through a real vault. `TestShellKevasoInRealVault` there runs the released kvo in the shell of a real vault.
