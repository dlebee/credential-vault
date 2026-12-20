// Package channels is the Mac side of a plugin channel.
//
// A channel is a TCP port on 127.0.0.1 or a Unix socket. Bytes accepted
// there are piped to the vault supervisor over vsock. This package does
// not read them. While the vault is locked, an accepted connection is
// closed with no bytes and no protocol message.
package channels
