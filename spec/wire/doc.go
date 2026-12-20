// Package wire frames the vsock link between the app and the vault supervisor.
//
// The app writes one open line ([WriteOpen]). The supervisor answers with one
// reply line ([WriteReply]): "ok" or "error" plus a reason. On a control
// connection, the rest of the stream is newline-delimited [Control] messages
// read and written with [Decoder] and [Encoder]. On a channel connection, the
// rest of the stream is a raw pipe copied with [Splice].
//
// Lines are size-capped (MaxOpenLine, MaxControlLine). Readers stop at the cap
// instead of buffering an unbounded stream. After a line that exceeds the cap
// the stream is no longer aligned; the caller closes the connection.
package wire
