// Package egress is the CONNECT proxy each vault's daemons use to reach the internet.
//
// Inside a vault, HTTPS_PROXY points at a listener that is carried over vsock
// to this process. [Proxy.Serve] handles one of those connections. It accepts
// HTTP CONNECT only, checks the destination against the vault's network rules,
// resolves the name once, and splices the bytes without decrypting TLS.
//
// A name is resolved once and the addresses are checked before any dial.
// Loopback, link-local, metadata, unspecified, 0.0.0.0/8, multicast, and
// broadcast addresses are always refused, including when they are wrapped
// in IPv4-mapped IPv6, NAT64, 6to4, or Teredo. Private ranges are refused
// unless the rule that allowed the connection names that exact host and
// [Options.Private] is set. After the CONNECT reply the proxy peeks the
// TLS ClientHello and refuses the tunnel when the SNI is missing or does
// not match the host. [Options.Plain] allows a stream that is not TLS,
// including a server-first protocol; a TLS ClientHello is still checked.
//
// [Proxy.Recheck] closes tunnels that no longer match after a rule changes.
// [Proxy.Snapshot] returns the counters and recent connections the Network
// tab shows. [Proxy.Close] writes coalesced refusal audit entries that
// are still inside their one-minute window.
package egress
