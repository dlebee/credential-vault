# Kevaso Admin plugin

First-party plugin. Keeps an administrator's sign-in to Kevaso clusters in the vault, and lets the `kvoadm` on your computer use it while the vault is open. kvoadm itself is not in the vault. For everyday work use the [Kevaso](../kevaso/README.md) plugin with a plain user: the two can be in one vault.

## Layout

```
plugins/kevaso-admin/
├── cvplugin.yaml
├── Makefile
├── wasm/        plugin.wasm (Go, wasip1, Extism ABI)
├── kvod/        daemon; its code is guest/kvod, shared with Kevaso
└── dist/        release folder, gitignored
```

## Sign-in

Make an invite for an administrator with what you have now:

```
kvoadm users invite NAME --group kevaso:cluster-admins
```

It prints a `kvo login` line and a one-time code. Paste the line in the tab, approve the address, and type the code in the app's own prompt. From there the sign-in is the Kevaso plugin's: the CA pinned by its fingerprint, the tokens on the vault's disk, renewal, sign-out, addresses and limits are as [its README](../kevaso/README.md#sign-in) says.

**Only administrators.** The user must be allowed to create invites, which in Kevaso only cluster administrators are. Any other sign-in is ended at once and nothing is kept. When an administrator is made a plain user later, the tab says so.

When both plugins are signed in to one cluster, each has asked for its address, and signing out of one leaves it open for the other.

## kvoadm on the computer

**Use this sign-in for kvoadm in Terminal** is a switch for each cluster, off by default. kvoadm works from a cluster's folder, the one with `cluster.yaml`. The tab proposes `~/.kevaso/clusters/NAME`; choose another with **Change folder…**.

Switching on:

1. The app reads the cluster's name and CA in the folder's `cluster.yaml`. The CA must be the one the vault signed in to.
2. It asks for your approval, which names the cluster, the vault and the folder. That one approval is for everything kvoadm does while the switch is on.
3. It writes `~/.kevaso/clusters.d/credential-vault-VAULT.yaml`, where kvoadm looks for sign-ins that another program holds (Kevaso's ADR 0016):

```yaml
clusters:
    home:                                  # the name in cluster.yaml
        dir: /Users/you/.kevaso/clusters/home
        ca: sha256:…
        proxy:
            socket: /Users/you/.cv/sockets/work/kevaso-admin/kvoadm.sock # the vault's kvoadm channel
            cluster: home                  # the name in the vault
```

**It goes off each time the vault locks**: with **Lock**, when its time runs out, when its machine stops, and when the app quits. After a crash the app removes the file when it starts again. Switching off, signing out, removing the plugin and removing the vault do the same. On again needs a new approval. The app remembers the folder, in the vault (`core/engine/kevasoadminhookup.go`).

Only the app says whether it is on, and for which clusters. What you approved is in the app's memory and nowhere else: `plugin.wasm` cannot add to it, and neither can a file that was put back or changed. A sign-out takes its cluster away, and signed in again it needs a new approval. The daemon starts with the switch off, also when it stopped and starts again in an open vault, until the app tells it what is on, within half a minute or when you open the tab.

## An invite for the Kevaso plugin

With the Kevaso plugin in the same vault, its tab offers **Sign in with Kevaso Admin**. It does not need the switch above.

1. You choose the cluster, a user name and a role: `viewer` or `editor`, Kevaso's own cluster roles, bound in every namespace as `kvoadm users invite NAME --cluster-role ROLE` does.
2. The app asks for one approval. It writes that text itself, from values it checked: the cluster, the user, the role, the vault and both plugins. The cluster's address needs no second one: this plugin has it open for the vault already, and Kevaso's name is added to that rule.
3. The app grants this plugin's daemon that one invite, for 2 minutes, and tells Kevaso's daemon to use it (`core/engine/kevasolink.go`). A grant is good for one invite. Without one the daemon makes none, whoever asks, and neither `plugin.wasm` can call for one.
4. Kevaso's daemon checks the cluster's CA, then asks this one for the invite over the vault's integration socket (`cv/kevaso/v1/invite`), and signs in with it. The code stays in the vault. It is in no view, log, audit entry or error, and the app does not have it either.

The invite is good for 2 minutes and never has a group. A name is refused when it is:

- a disabled user: an invite would let them in again
- in any group
- bound to anything but that role, in the cluster or in a namespace, so an administrator too
- this plugin's own user

Any other existing user is taken and gets another sign-in: one with exactly that role, and one without any rights, who then has the role.

When Kevaso is already signed in to a cluster under that name, the app refuses before it asks: sign out there first.

The activity has `kevaso.link.started` when you approved it, then `kevaso.link.done` or `kevaso.link.failed`. Only the start is there when the vault locked, or a daemon or the plugin restarted, in between; when such a sign-in failed, Kevaso keeps the cluster's address.

**When the sign-in fails** the app takes the cluster's address away from Kevaso again. After the invite was made, the daemon also deletes the role binding it made, and the tab says what is left in the cluster: a user without a role or a sign-in, and perhaps an invite that nobody has seen and that ends in 2 minutes. When the vault locks in that moment, or the cluster is away, the role binding can stay too. Look with `kvoadm users list` and `kvoadm kvo get clusterrolebindings`; `kvoadm users disable NAME` ends such a user.

## What you remove yourself

The app does not change or delete your files. While a folder's `local.yaml` still names a certificate, kvoadm refuses to use the vault for it and says to keep one. Do this once, with the switch off:

1. End the old certificate with `kvoadm users resign HOST --name USER --revoke-older`. It makes a new one, which goes with the next steps.
2. Remove the lines `certificate:` and `key:` from the folder's `local.yaml`.
3. Delete the files they name, `admin.crt` and `admin.key`, and copies in backups.

Keep a way back in that does not need this vault: another administrator, or SSH to a control plane, from which kvoadm can make a new certificate.

## What works

| Works | Does not work while the switch is on |
|---|---|
| `host list`, `sync`, `drain`, `uncordon`, `addresses` | every command that logs in to a machine: `system install`, `system add`, `worker install`, `upgrade`, `backup`, `reset`, `users resign`, … |
| `users list`, `users invite`, `users disable` | |
| `restore status` | |
| `kvo …`, any kvo command that works with a proxied context | `kvo login`, `kvo plugin token` |

kvoadm itself refuses those commands for a folder that has a proxy. They need your SSH key, not this sign-in: switch off first.

What the vault passes on (`guest/kvod/proxy.go`) is what it does for kvo, and three requests more:

| Request | Answer |
|---|---|
| `/clusters/NAME/apis…`, `…/auth/whoami`, `…/auth/can-i`, `…/healthz` | goes to that cluster with its access token, whatever the method |
| `GET …/admin/users`, `POST …/admin/users/USER/disable`, `POST …/admin/invites` | goes to that cluster with its access token |
| any other path: `/renew`, `/enroll`, `/oidc/`, `/join/`, `/agent/`, `/admin/certs`, `/admin/backup`, `/admin/kms/…`, `/admin/join-tokens` | `ProxyRefused`, not sent |
| a cluster the switch is not on for | `ProxyOff` |

**Everything under `/apis/` passes.** That is every kind the cluster has, to read, make, change and delete: silos and shells in them, the values of secrets, hosts, policies, roles and role bindings, and tokens for service accounts. So the refused paths above are not a limit on what an administrator's rights can do: with a role binding or a service account's token, a program can keep every right in the cluster without this vault. What is refused are requests that kvoadm does not need here, and that make certificates, join tokens and backups or touch the encryption keys. In Kevaso those are at the paths above only, not under `/apis/`.

The other answers, the refused spellings of a path, the upgrades, the headers that are dropped and the search of every answer for the vault's tokens are in the [Kevaso README](../kevaso/README.md#kvo-on-the-computer).

## Limits

- **While it is on, any program running as you can administer the cluster**, and can make itself an administrator who stays (R24 in [docs/known-risks.md](../../docs/known-risks.md)). Switch it off when you are done.
- It needs a kvoadm that reads `~/.kevaso/clusters.d`: Kevaso v0.1.0-rc.30 or later. An older one does not see the vault.
- With `KVOADM_HOME` set, kvoadm looks for `clusters.d` there and does not see the vault.
- A folder can go through one vault at a time.
- `kvoadm kvo` writes `kvo-admin.yaml` in the cluster's folder. It is kvoadm's file, has no credential, and stays when the switch goes off.
- While the vault is locked kvoadm does not say so: its file is gone, so kvoadm looks for a credential in the folder and finds none.

## Daemon protocol (control)

As [Kevaso's](../kevaso/README.md#daemon-protocol-control), with these differences:

| Method | Result |
|---|---|
| `status` | each cluster also has `ca`, its CA's fingerprint, and `folder` |
| `folder` | params `{name, folder}`; status. The folder to propose next time |
| `macSwitch` | params `{on, clusters: {NAME: CA}}`; from the app only |
| `grantInvite` | params `{id, name, user, role, ca}`; the person approved this invite. From the app only |
| `dropInvite` | params `{id}`; takes a grant back. From the app only |
| `cv/kevaso/v1/invite` | params `{id}`; `{code}`, once for each grant. From Kevaso's daemon, through the vault's supervisor |
| `cv/kevaso/v1/invite-done` | params `{id, ok}`; `{left}`. The sign-in is over; when it failed, what is left in the cluster |

## Tests

```
go test -race -tags fakes ./guest/kvod
go test -tags fakes -run Kevaso ./core/engine
cd plugins/kevaso-admin && go test -race -tags fakes ./...
```

The cluster is `core/fakes/kevaso`. `CV_KVOADM=<path to kvoadm>` also runs the real kvoadm against it, here and in `itest/vm` `TestHostKvoadmThroughVault` through a real vault. `TestHostKevasoLinkThroughVault` signs Kevaso in with Kevaso Admin there.
