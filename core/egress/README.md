# egress

CONNECT proxy each vault's daemons use to reach the internet. Inside the vault, `HTTPS_PROXY` is carried over vsock to this process. The proxy allows a destination only when the vault's network rules allow it, then splices the bytes. It does not decrypt or terminate TLS.

```bash
go test -race -count=1 -tags fakes ./core/egress/...
```

The fake internet is imported only from `internet_test.go`, which is built with `-tags fakes`. The proxy itself does not import a fakes package.

## API

```go
p, err := egress.New(store, func(vault string) (*audit.Log, error) {
    return logs[vault], nil
},
    egress.WithDialContext(dial),
    egress.WithResolver(net.DefaultResolver),
    egress.WithGeneration(generation),
    egress.WithClock(now),
    egress.WithAfterFunc(after),
)

err = p.SetOptions("prod", "db.internal:443", egress.Options{Private: true})

err = p.Serve(ctx, conn, egress.Identity{Vault: "prod", Plugin: "git", Daemon: "proxy"})
err = p.Recheck("prod")
snap, err := p.Snapshot("prod", since)
err = p.Flush()
err = p.Close()
```

`New` requires a rules store, a log function, a dialer, and a resolver. There is no fallback to the network.

`Serve` handles one connection:

- Anything other than `CONNECT` is answered with 405.
- A refused destination is answered with 403 and the body `{"error":"refused","reason":"...","host":"...","rule":"..."}`.
- An allowed destination is resolved once, every address is checked, and the dialer is called with a pinned IP. `DialHost` and `PinnedIPs` read the CONNECT name and the accepted addresses from the dial context.
- The proxy replies `200 Connection Established`, peeks the TLS ClientHello, and refuses the tunnel when the SNI is missing or does not match the host. A ClientHello that carries Encrypted Client Hello (extension `0xfe0d`) is refused too, whatever its SNI: the name the proxy could read is a cover name. A rule with `Options.Plain` may carry a stream that is not TLS. Upstream bytes are copied to the client immediately, so a server-first protocol can deliver its banner while the client is silent. A short client-first prefix that is not TLS is forwarded as soon as it arrives. A stream that is TLS is still checked for SNI.
- Bytes are copied both ways and counted. `BytesIn` is traffic from the internet to the daemon. `BytesOut` is traffic from the daemon to the internet.

`Recheck` is called by the rules owner after every change. Tunnels that no longer match are closed. A tunnel whose rule still allows it stays open. If the vault's rules cannot be loaded, every tunnel of that vault is closed.

`Snapshot` returns per-rule counters (connections, bytes in, bytes out, last used) and a bounded ring of connection records (time, host, bytes, duration, result). `since` filters the records and the refused bursts. The counters are cumulative for the life of the proxy and include tunnels that are still open. A zero `since` keeps every retained record.

## Address policy

The name is resolved once. If any returned address is refused, the connection is refused and nothing is dialed.

Always refused, whatever the rules:

- loopback (`127.0.0.0/8`, `::1`)
- link-local (`169.254.0.0/16`, including `169.254.169.254`, and `fe80::/10`)
- unspecified and the rest of `0.0.0.0/8`, multicast, and broadcast
- the same checks after unwrapping IPv4-mapped IPv6, NAT64 (`64:ff9b::/96`), the deprecated IPv4-compatible form, 6to4 (`2002::/16`), and Teredo (`2001::/32`). A Teredo address is checked as both the server IPv4 and the client IPv4 inside it.

RFC1918, CGNAT (`100.64.0.0/10`), and unique local (`fc00::/7`) are refused unless `Options.Private` is set on the rule that allowed the connection and that rule is an exact host. A wildcard rule never opens a private range.

An IP literal is classified before the rules reason is used, so `127.0.0.1` is reported as a loopback address. Short, octal, and hex IPv4 forms are classified the same way. A public IP literal is still refused, because rules never match an IP. The one exception is an address that has a rule of its own (`core/rules/address.go`): it is dialed as it is, without a lookup, also when it is private, and the hello must have no server name or that address.

## Audit

Each decision is an audit entry. Kinds are `egress.allowed` and `egress.refused`. `Fields` uses:

`actor` (`vault/plugin/daemon`), `dst_host`, `dst_ip`, `dst_port`, `rule`, `rules_generation`, `disposition` (`allowed` or `refused`), `status_detail`, `request_id`.

A refused entry also carries `count`.

If the rules cannot be loaded, the generation cannot be read, or the rules call returns an error, the vault fails closed: the connection is refused and the audit entry says why. That entry is written immediately.

Other refusals of the same vault, plugin, daemon, host:port, and reason within one minute stay in memory and become one audit entry when the minute ends. A timer writes that entry when the window ends, even if nothing else runs. `Serve`, `Recheck`, `Snapshot`, and `Flush` also write a window that has closed. `Close` writes every pending bucket, including a window that is still open. The activity snapshot shows the count immediately. Tests inject `WithAfterFunc` so the timer follows the injected clock.

A request refused before any rule is looked at (not `CONNECT`, a target that is not host:port, a plugin or daemon name that is not a name) is merged the same way, by identity and reason alone: the entry shows the latest target, cut to 128 printable bytes, and a name that is not a name is left out. One vault has at most 64 pending entries a minute; refusals beyond that are one entry that names no destination.

An allowed TLS entry is written after the SNI check and before any client bytes are forwarded. A Plain tunnel is audited as allowed when it is accepted, so a server-first stream can be recorded while the client is still silent; a later TLS ClientHello with a missing or mismatched SNI is still refused and the tunnel is closed. If the allowed write fails, the tunnel is closed and no payload is sent upstream.

## Decisions

- The dialer receives the pinned IP, not the name, so a normal `net.Dialer` does not look the name up again. The fake internet dials by name, so a test dialer reads `DialHost` and calls the fake with that name.
- The resolver is injected. Tests use a map and never call DNS.
- Rules generation is injected. `core/rules` does not expose a counter, so the rules owner passes one that rises on each change.
- `Options` live on the proxy. The rules file has no option field.
- Private ranges follow the deciding rule only. A more specific exact rule can allow a private address that a wildcard would not.
- `Open` opens a `Passage`: one host and port for one daemon, without a rule, for a while or one connection. A rule that blocks the host still wins, and so does the address policy. When it ends, what went through it is cut unless a rule now allows it. `Dial` is for the app's own look at a server under the same limits.
- SNI is read from the first TLS record only, with a size cap of one TLS record and a short timeout (5s by default). The proxy does not complete the handshake. With `Options.Plain`, that timeout is not applied: the stream is spliced, and SNI is checked only when the first client bytes are a TLS record.
- The refusal timer uses `time.AfterFunc` by default. `WithAfterFunc` replaces it. The delay is computed from the injected clock.
- A refusal after the 200 reply cannot change the status. The proxy closes the connection and audits the refusal.
- Connection records do not include an HTTP method or path. Those bytes are inside TLS, which the proxy does not decrypt.
- `core/rules` is asked with the daemon name. Every daemon of a plugin shares that plugin's rules, which is what `Allowed` already does.

## Open issues

- A dialer that ignores the pinned IP and resolves the name again can still rebind. The proxy itself looks the name up once.
- The audit timestamp of a coalesced refusal is the time it is written, which is when the window ends or when `Close` runs. The activity row keeps the time of the first refusal.
- The coalesce key also includes the plugin and the reason, so one entry never mixes two plugins or two reasons. The brief names vault, daemon, and host:port.
- `core/rules` has no generation counter. Until it does, a caller that forgets to bump the injected generation still gets the right allow or deny, but the audit field stays stale.
- Rule options are in memory. Restarting the process clears `Private` and `Plain`.
- There is no per-vault connection cap and no idle timeout on a tunnel. `Recheck` and the serve context are what close a tunnel that should not stay open.
- A ClientHello split across TLS records is refused. Current clients send it in one record.
- The Network tab's request text ("watch pods", "GET /user") is not available here, because the proxy does not decrypt TLS.
