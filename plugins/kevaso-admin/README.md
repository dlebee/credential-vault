# Kevaso Admin plugin

First-party plugin. Keeps an administrator's sign-in to Kevaso clusters in the vault, and lets kvoadm use it while the vault is open: the one it brings for the vault's shell, and the one on your computer. For everyday work use the [Kevaso](../kevaso/README.md) plugin with a plain user: the two can be in one vault.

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

Over SSH only, as kvoadm itself works: with a key that the [SSH plugin](../ssh/README.md) of the same vault keeps. Without that plugin, or a key in it, the tab says to add them first.

1. Give a control plane's SSH address, `[user@]address[:port]`: an IPv4 address or a name. The user is `root`, or one who may use `sudo` without a password, such as `ubuntu` on many cloud machines. Without one it is who kvoadm logs in as at that address, when `~/.kevaso/clusters/*/cluster.yaml` has it with the same server key, and otherwise `root`. Choose the key. A name for the cluster is optional.
2. The app gets the machine's server key, without logging in, and asks for one approval that shows it:

   > Kevaso Admin logs in once as root@192.0.2.10:22 (server SHA256:…) with the SSH plugin's key work (SHA256:…), and keeps an administrator's sign-in to the cluster there (port 6443) in vault work.

   For another user than root it also says "works there as root with sudo".

   **Compare the server key with the one you know.** The app refuses another key than kvoadm has for that address in `~/.kevaso/clusters/*/cluster.yaml`, or than this plugin saw at the last sign-in there. A machine has several: when any of them is the known one, that is the one the approval shows and the login takes. Otherwise nothing but you checks it. In a text that would be too long the key's own fingerprint is left out; the tab shows it.
3. The app grants the SSH plugin's daemon one signature for exactly this server key, user and key, for 2 minutes, and opens the way to the SSH port for one connection (`core/engine/kevasossh.go`). The private key stays in that daemon.
4. This plugin's daemon logs in (`guest/kvod/ssh.go`). It runs one fixed script that reads who it is, the cluster's CA, kevasod's unit and the API's addresses. A user who is not root runs it with `sudo -n`, which never asks for a password.
5. It has kevasod sign an administrator's certificate, with `kevasod admin sign-user` as kvoadm does, for a new name of the vault's own: `credential-vault-` and ten random characters. The key is made in the daemon's memory and goes nowhere else.
6. With that certificate it asks the cluster's API for one invite, for the administrator of this vault, and signs in with it. The CA is the one read over SSH. The code is good for 2 minutes, stays in the daemon and is in no view, log or error.
7. It ends the certificate: `sign-user --replace` for the same name, which in Kevaso ends every certificate of that name before it, and of no other. That makes one more certificate, whose key is dropped at once. Then the SSH connection ends.

The API is reached at the address you gave, on port 6443, when the machine says that this is one of its addresses. When it names only others, the app asks a second time and shows them all. The addresses get a rule only when the sign-in went well. The way to the SSH port never does.

Signing in again to the same cluster uses the same user, as long as they are enabled and in no other group; otherwise a new one is made. No other user is changed, and no certificate of another name is.

**What stays of the certificates.** kevasod signs them for 30 days and has no way to take one back but a newer one. So the last one of each sign-in is valid for 30 days, and nobody has its key. When the first one could not be ended, the tab says so. When the vault locks in between, or the machine goes away, nothing can say so: then the first one is valid for 30 days too, and its key went with the daemon's memory.

**When it fails** the tab says why, the addresses are closed and the grant is gone. When the user was made for this sign-in, they are switched off again, and the tab names them. When the vault locks in between, or the machine goes away, that user can stay: an administrator without a sign-in, and perhaps an invite nobody has seen that ends in 2 minutes. `kvoadm users list` shows them, and `kvoadm users disable NAME` ends them. The user also stays after a sign-out.

If the sign-in went well but its address could not be kept, because you blocked it meanwhile, the vault signs out of the cluster again and the tab says so.

The activity has `kevaso.ssh.looked` with the address, `kevaso.ssh.started` with the server key and the key when you approved it, then `kevaso.ssh.done` or `kevaso.ssh.failed`. The SSH plugin's own `ssh login` is there too.

From there the sign-in is the Kevaso plugin's: the tokens on the vault's disk, renewal, sign-out, addresses and limits are as [its README](../kevaso/README.md#sign-in) says.

**Only administrators.** The user must be allowed to create invites, which in Kevaso only cluster administrators are. Any other sign-in is ended at once and nothing is kept. When an administrator is made a plain user later, the tab says so.

When both plugins are signed in to one cluster, each has asked for its address, and signing out of one leaves it open for the other.

## The tab

One table has a row for each cluster:

| Column | |
|---|---|
| Cluster | its name in this vault |
| Control plane | who logged in where, `user@address`, with the port when it is not 22 |
| SSH key | the name the SSH plugin has for that key now, or "removed from SSH". The vault remembers the key's fingerprint only |
| Status | Signed in, Sign in again (it has ended), Not reachable, Not an administrator, or Problem |
| kvoadm | whether the switch is on |

A "–" is what a sign-in of an earlier version did not write down; signing in again adds it.

Select a row for that cluster's switch, folder, user and **Sign out**, and what is wrong when something is. **Sign in again…** opens the form with the address and key of last time, and the name is fixed. **Add a cluster…** opens an empty one.

## kvoadm on the computer

**Use this sign-in for kvoadm in Terminal** is a switch for each cluster, off by default. kvoadm works from a cluster's folder, the one with `cluster.yaml`. The app makes it in `~/.kevaso/clusters/NAME` when you switch on and nothing is there, so kvoadm needs no setup of its own on this computer. It then has the cluster's name, addresses and CA, and no credential, and it stays when the switch goes off. `kvoadm host sync --cluster NAME` fills in the hosts. To use a folder you have, choose it with **Change folder…**.

An app before 0.19 (Windows: 0.6) makes no folder: it asks for one you have.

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

## kvoadm in the vault's shell

The plugin brings kvoadm, from Kevaso's own releases, and it is ready in the vault's shell after the sign-in: `kvoadm users list`, `kvoadm host list`, `kvoadm kvo get silos -A`. With several clusters say which: `kvoadm users list --cluster NAME`.

The daemon makes a cluster folder of the vault's own for each cluster, `~/.kevaso/clusters/NAME` in the vault's home, with the name, the addresses and the CA in `cluster.yaml`, and names its socket in `~/.kevaso/clusters.d/credential-vault.yaml`. There is no certificate, key or token in them. `kvoadm host sync` fills in the hosts and they stay. A sign-out takes the folder away. A folder you made there yourself, for another cluster or with a credential in it, is left alone, and kvoadm then does not use the vault for it.

- **There is no switch and no approval for it**, as for kubectl with an administrator's kubeconfig: the switch above is for the programs of your computer. While the vault is open, whatever runs in it can administer the cluster: the shell, and the daemons and tools of its other plugins (R24 and R12 in [docs/known-risks.md](../../docs/known-risks.md)).
- What the vault passes on is the same as for the computer, and so is [what works](#what-works). Commands that log in to a machine are refused by kvoadm, which says that a proxy holds the sign-in. Run them on your computer, in a folder that does not go through the vault.
- The version is `>=0.1.0-rc.31 <0.2`, as for [kvo](../kevaso/README.md#kvo-in-the-vaults-shell). A vault that had the plugin before it brought kvoadm gets it with **Check for updates**.
- Removing the plugin deletes these files, also from a vault that is locked then: at its next unlock. A folder with a credential that you made in the shell stays in the vault.

## An invite for the Kevaso plugin

With the Kevaso plugin in the same vault, **Add a cluster…** in its tab uses this one: it makes the invite. It does not need the switch above.

1. The cluster is chosen already, and there is a menu only when there are several that Kevaso is not signed in to. The user name is `vault-`, the vault's name and four random characters, so it is a new one each time; change it if you like. The role is `viewer`; the others are `editor` and administrator (`cluster-admin`): all three are Kevaso's own cluster roles, bound in every namespace as `kvoadm users invite NAME --cluster-role ROLE` does.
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
| `status` | each cluster also has `ca`, its CA's fingerprint, `cert`, the CA itself, `folder`, and `machine`, the control plane's address and server key, who logged in and the SSH key's fingerprint; `link` is the `id` of the last `signInOverSSH` that is over |
| `signInOverSSH` | params `{login: {id, host, port, user, hostKey, key, name}}`; status, then a `signInDone` notification. From the app only |
| `addressesOpen` | params `{id, why}`; the answer to the `sshAddresses` notification `{id, name, servers}`; empty `why` is yes. From the app only |
| `prepare`, `forget`, `signInWith` | not there: it takes no login line and no code |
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

The cluster and its control plane's SSH server are `core/fakes/kevaso`. `CV_KVOADM=<path to kvoadm>` also runs the real kvoadm against it, here and in `itest/vm` `TestHostKvoadmThroughVault` through a real vault. `TestHostKevasoLinkThroughVault` signs Kevaso Admin in over SSH there, and Kevaso with it, and `TestShellKevasoInRealVault` runs the released kvoadm in the shell of a real vault.
