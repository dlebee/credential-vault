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

Only the app says whether it is on, and for which clusters. `plugin.wasm` cannot, and neither can a file: a record that was put back or changed switches nothing on.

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
| `/clusters/NAME/apis…`, `…/auth/whoami`, `…/auth/can-i`, `…/healthz` | goes to that cluster with its access token |
| `GET …/admin/users`, `POST …/admin/users/USER/disable`, `POST …/admin/invites` | goes to that cluster with its access token |
| any other path: `/renew`, `/enroll`, `/oidc/`, `/join/`, `/agent/`, `/admin/certs`, `/admin/backup`, `/admin/kms/…`, `/admin/join-tokens` | `ProxyRefused`, not sent |
| a cluster the switch is not on for | `ProxyOff` |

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

## Tests

```
go test -race -tags fakes ./guest/kvod
go test -run Kevaso ./core/engine
cd plugins/kevaso-admin && go test -race -tags fakes ./...
```

The cluster is `core/fakes/kevaso`. `CV_KVOADM=<path to kvoadm>` also runs the real kvoadm against it, here and in `itest/vm` `TestHostKvoadmThroughVault` through a real vault.
