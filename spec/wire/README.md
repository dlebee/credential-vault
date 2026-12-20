# spec/wire

Framing for the vsock link between the app and the vault supervisor. The supervisor is the program inside the vault that owns plugin daemons. This package does not open vsock sockets; it reads and writes an `io.Reader` / `io.Writer` the caller already has (a real vsock, a `net.Pipe`, or a unix socket in tests).

Two kinds of connection share one handshake. They diverge after the supervisor says `ok`.

1. **Control.** One connection per plugin. After `ok`, each line is `{"daemon":"<name>","msg":<json-rpc object>}`. The supervisor routes `msg` to that daemon and wraps the daemon's JSON-RPC the same way on the way back.
2. **Channel.** One connection per pipe. The open line names the daemon and the channel. After `ok`, both sides are a raw byte pipe. The app copies bytes and does not look at them. `Splice` is that copy, and its byte counts are what the audit log records.

## API

```go
WriteOpen(w io.Writer, o Open) error
ReadOpen(r io.Reader) (Open, error)

WriteReply(w io.Writer, err error) error
ReadReply(r io.Reader) error

NewEncoder(w io.Writer) *Encoder
(*Encoder).Encode(c Control) error

NewDecoder(r io.Reader) *Decoder
(*Decoder).Decode() (Control, error)

Splice(a, b io.ReadWriteCloser) (Counts, error)
```

`Open` is either a control connection (`Plugin` only; `IsControl`) or a channel pipe (plugin, daemon, and channel; `IsChannel`). `WriteReply(w, nil)` writes `ok\n`. Any other error writes `error <reason>\n`. `ReadReply` returns nil for `ok`, and a `*ReplyError` (`errors.Is` `ErrRefused`) for a refusal. I/O and framing failures are other errors.

`Control.Msg` is a `json.RawMessage`: the JSON-RPC object, not a string, and not parsed here. `Counts.AToB` is bytes copied from the first `Splice` argument to the second; `BToA` is the other way.

Limits, exported as `MaxOpenLine` (4 KiB) and `MaxControlLine` (1 MiB), do not count the terminating `\n`.

## Decisions

- **Strict JSON at the envelope only.** Unknown fields, duplicate top-level keys, trailing values, nulls, and the wrong JSON types are refused. Duplicate keys inside `msg` are left as they arrived. JSON-RPC method names, ids, and versions belong to the protocol package.
- **`msg` must be one JSON object.** That matches a single JSON-RPC message per line (request, response, or notification). Arrays (JSON-RPC batches), scalars, and null are refused.
- **One physical line.** The delimiter is `\n` only. A raw `\n` or `\r` anywhere in the line, including inside pretty-printed JSON, is refused. Escaped newlines inside JSON strings are fine. Writers emit compact JSON and no `\r`.
- **Names are `[a-z0-9-]{1,63}`.** That is the whole rule: a leading hyphen is legal, uppercase is not. A channel open must carry both daemon and channel. Plugin-only is control. One of the two is refused.
- **No read-ahead in `ReadOpen` / `ReadReply`.** They read a byte at a time and stop at `\n`, so the next byte on the same reader is the first byte of the next frame, or the first raw channel byte. `Decoder` may buffer up to 32 KiB of read-ahead plus one line, and it owns the reader after `NewDecoder`.
- **Overlong lines stop the reader.** At the cap plus one byte the read returns `ErrLineTooLong` and does not keep reading. `Decoder` sticks: later `Decode` calls return that error. The caller closes the connection. Resyncing by scanning for a later newline would read an unbounded stream.
- **`WriteReply` round-trips `*ReplyError`.** A `*ReplyError` is written from its `Reason`, not from `Error()`, so a refusal read on one connection can be written on another without picking up the `open refused:` prefix. Any other error is written from `Error()`. Empty reasons and reasons that contain a newline are refused, and nothing is written.
- **Half-close, then the caller closes.** When `Splice` sees a clean EOF, it calls `CloseWrite` on the other side so that side's peer sees EOF while its own writes can still finish. On a hard error it `Close`s that destination so the other goroutine unblocks. `Splice` does not close the read sides; the caller closes both arguments after `Splice` returns. Unix and TCP connections implement `CloseWrite`. `net.Pipe` does not, so on a pipe `Splice` leaves that side open and the caller closes it; a full `Close` on EOF would abort the reverse copy.
- **Counts are returned with the error.** A failed copy still reports how many bytes were written, which is what an audit line needs.

## Open issues

- There is no version or token on the open line. Both ends are this program. A second framing version would need a new field, and unknown fields are refused, so that would be a new line shape, not an extension of this one.
- Refusal reasons are free text. There is no catalog of reason codes, and `ReadReply` cannot tell a supervisor refusal from a reason that happens to look like one beyond the `error ` prefix.
- `Encoder` and `Decoder` are not safe for concurrent use. One control connection is read and written from two goroutines only if each direction has its own value.
- JSON-RPC batches are refused because `msg` must be an object. A batch would be a protocol change, not a silent acceptance.
- After `ErrLineTooLong` the unread tail of the line is still on the connection. Closing it is the caller's job; this package will not drain an attacker-sized line.
- `Splice` assumes `CloseWrite` unblocks the peer's `Read`, and that `Close` unblocks a stuck `Read` after a hard error. That is true of unix sockets, TCP, and `io.Pipe`. `net.Pipe` has no `CloseWrite`, so it cannot half-close; tests copy a counted payload and then close. A closer that does not unblock `Read` can leave `Splice` blocked.
