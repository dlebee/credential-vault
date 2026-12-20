# channels

The Mac side of a plugin channel. A channel is a TCP port on `127.0.0.1` or a Unix socket. Bytes accepted there are piped to the vault supervisor over vsock. This package does not read them.

It uses `spec/manifest` for the channel list, `spec/protocol` for the map handed to `start`, `spec/wire` for the open line and the splice, `core/ports/vm` to dial the guest, and `core/audit` for the log. Tests use `core/fakes/vm`.

```bash
go test -race -count=1 -tags fakes ./core/channels/...
```

## API

```go
svc, err := channels.Open(root)          // creates root at 0700
err = svc.SetAuditor("prod", log)        // *audit.Log
err = svc.SetMachine("prod", machine)    // vm.Machine, may be nil
err = svc.SetLocked("prod", true)        // cuts open pipes; listeners stay

got, err := svc.Start("prod", manifest)  // map[string]protocol.Channel
err = svc.Stop("prod", "git")            // listeners and pipes; ports stay
err = svc.Close()
```

`Start` returns the `channels` object of the plugin `start` method. A TLS channel looks like:

```go
protocol.Channel{
    Address: "https://127.0.0.1:41020",
    CA:      "<root>/channels/prod/hello/api/ca.pem",
    Cert:    "<root>/channels/prod/hello/api/cert.pem",
    Key:     "<root>/channels/prod/hello/api/key.pem",
}
```

Plain TCP is `127.0.0.1:<port>` with empty certificate fields. Unix is the socket path, also with empty certificate fields. The map is a copy. A second `Start` while that plugin is running returns the same addresses.

`SupervisorPort` (1031) is the guest vsock port every accepted connection dials. The open line is `wire.Open{Plugin, Daemon, Channel}`.

## What an accepted connection does

1. If the vault is locked, the connection is closed with no bytes and no protocol message. The listener stays up, so the port does not move.
2. A TLS channel finishes the handshake and requires a client certificate signed by that vault's CA. A bad or missing certificate is closed here.
3. Otherwise `Machine.Dial(ctx, SupervisorPort)`, `wire.WriteOpen`, `wire.ReadReply`, then `wire.Splice`. The client is the first splice argument, so `Counts.AToB` is bytes toward the vault. A client EOF half-closes the vsock when it implements `CloseWrite`. A vsock with no `CloseWrite` is closed, so the splice returns.
4. `SetLocked(vault, true)` closes pipes that are already open. `SetMachine` to a different machine, including nil, does the same.

A vault with no machine, or a supervisor that refuses the open, closes the client without splicing. A machine crash ends the splice with `vm.ErrReset`.

## Audit

`SetAuditor` is required before `Start`. Kinds:

| Kind | When | Fields |
| --- | --- | --- |
| `channel.open` | the supervisor accepted and the splice is about to start | `daemon`, `channel`, `to_vault=0`, `from_vault=0` |
| `channel.close` | the splice returned | same, with the byte counts; `reason=reset` if the machine crashed |
| `channel.refuse` | closed before a splice | same, counts 0, plus `reason` |

`reason` is `locked`, `tls`, `dial`, `refused`, or `off`. A channel marked `http: true` also answers a refused `locked` or `off` connection with `HTTP/1.1 503` and a JSON `message` (after reading the request head), so HTTP clients can say why; a TLS channel answers only after its handshake. The field values are those tokens. Channel bytes are not a field.

## On disk

```
<root>/
  channels/<vault>/ca.pem          # vault CA certificate
  channels/<vault>/ca.key          # vault CA private key, 0600
  channels/<vault>/<plugin>/<channel>/
    port                           # remembered TCP port
    ca.pem                         # copy of the vault CA
    cert.pem                       # client certificate
    key.pem                        # client private key
    server.pem                     # listener certificate
    server.key                     # listener private key
  sockets/<vault>/<plugin>/<channel>.sock
```

Directories are `0700`. Files and the socket are `0600`. Only TCP channels get a `channels/...` directory. Only TLS channels get certificates. The CA private key is not copied into the channel directory. The three paths in the start map are `ca.pem`, `cert.pem`, and `key.pem`.

The first `Start` for a TCP channel listens on `127.0.0.1:0` and writes the port. Later starts, including a new `Open` of the same root, bind that port again. If it is taken, `Start` returns an error and leaves the file alone. A port file that is not a single integer from 1 to 65535 is an error. Unix sockets are removed when the listener stops, and a leftover socket file is removed on the next start. A symlink in the way is an error.

Certificates are ECDSA P-256 and last ten years, clamped to the CA. The server certificate names `127.0.0.1`. A certificate that is already on disk is reused when it still verifies; it is not regenerated.

## Decisions

- The start map is `protocol.Channel`, so the engine can put it on `protocol.StartParams` without translating. `Start` checks that the map validates.
- Names are the overlap of a manifest id and a start-params slug: a letter, then letters, digits, or dashes, not ending in a dash. A channel name that cannot be a start-params key is refused. Two daemons that use the same channel name are refused, because the start map has one key per name.
- TLS addresses use the `https://` scheme. Plain TCP has no scheme. That matches the examples in `spec/protocol`.
- The filenames are `cert.pem` and `key.pem`, as this package was asked to write them. The manifest spec's Hello sketch says `client.pem` and `client.key`. Plugins are given the paths, so they do not need the sketch's names.
- One CA per vault. Any unexpired client certificate it signed is accepted on any TLS channel of that vault. The check is `RequireAndVerifyClientCert`.
- Locked and stopped listeners stay bound while the plugin is running, and the accepted socket is closed. A tool sees a dropped connection, not a message that says the vault is locked. `Stop` and `Close` drop the listener.
- The port is remembered in a file next to the certificates so a restart of the process keeps exported kubeconfigs and curl lines working. A taken port is a failure rather than a silent move.
- `SupervisorPort` is 1031. The previous guest used 1024–1030 for separate services. Control connections use this same port; the open line is what distinguishes them. The guest package does not exist yet, so the constant lives here.
- Splice runs only after `Handshake` returns. On TLS 1.3 the client can observe the server Finished before the server has accepted the client certificate. Those bytes are not forwarded.
- A handshake that sends no bytes within 10 seconds is closed. The splice itself has no idle timeout; `Stop`, lock, and a machine crash end it.
- Client EOF uses `CloseWrite` on the vsock when the connection implements it, so the vault can still send. `net.Pipe` (the fake VM) and a macOS vsock are not guaranteed to implement `CloseWrite`. That vsock is closed instead, the splice returns, the pipe is untracked, and `channel.close` is written with the byte counts and no `reason`.

## Open issues

- A client certificate is not pinned to one channel. A certificate issued for one channel of the vault is accepted on the others.
- `Start` and `Stop` for the same plugin must not overlap. A `Stop` that runs while `Start` is still binding can return before the listeners exist, and `Start` then publishes them.
- Two processes on the same root can both try to bind a port or write a certificate. There is no cross-process lock.
- The CA private key is on the Mac, mode `0600`. Anyone who can read it can mint client certificates. The channel directory does not contain it.
- A crash after the port is chosen and before the port file is synced can pick a different port next time. A crash after the file is synced reuses the port.
- Directory fsync errors `EINVAL` and `EPERM` are ignored, same as the audit log and the export store.
- `Open` refuses a root that is itself a symlink. It does not inspect the parents of root.
- There is no UDP channel. The manifest does not allow one.
- Refusal text from the supervisor is not copied into the audit log. The field is the token `refused`.
- A vsock with no `CloseWrite` is closed when the client finishes sending. Bytes the vault has not written yet are dropped. A connection that implements `CloseWrite` is half-closed and can still send.
