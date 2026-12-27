# appsock

Unix socket between the running macOS app and the command-line helper.
The app listens at `<root>/run/app.sock` (`~/.cv` in the app). The helper
(`cmd/cv`) is the client.

```bash
go vet ./core/appsock/...
go test -race -count=1 ./core/appsock/...
```

## API

```go
s, err := appsock.Listen(path, handler) // handler implements appsock.Handler
err = s.Close()

c, err := appsock.Dial(path)
stream, err := c.MCP(ctx, token)                 // io.ReadWriteCloser
sock, err := c.SSHAgentFor(ctx, publicKey)       // absolute agent socket
st, err := c.Status(ctx)                         // appsock.Status
```

`Handler`:

```go
MCP(ctx context.Context, token string, stream io.ReadWriteCloser) error
SSHAgentFor(ctx context.Context, publicKey string) (string, error)
Status(ctx context.Context) (appsock.Status, error)
```

## Wire

One JSON open line per connection, like `spec/wire`. The line is at most
4 KiB, not counting the newline. Unknown fields, duplicate keys, trailing
data, and a carriage return are refused.

| Open | After the line |
| --- | --- |
| `{"op":"mcp","token":"<pairing token>"}` | The connection is the MCP stdio stream. No ack. |
| `{"op":"sshAgentFor","publicKey":"<ssh public key line>"}` | `{"socket":"<absolute path>"}` or `{"error":"..."}` |
| `{"op":"status"}` | `{"version":"...","vaults":[{"name","state"}]}` |
| `{"op":"shell","vault":"<name>","cols":80,"rows":24}` | `{}` and then `spec/wire` shell frames, or `{"error":"..."}`. The vault must be a vault name: 1 to 32 of `a-z`, `0-9` and `-` |
| any other `op` | `{"error":"unknown op"}` |

## Decisions

- Listen creates the parent directory 0700 when it is missing. An existing
  directory that is group- or world-writable, a symlink, or owned by
  another user is refused. The socket is chmod 0600 after bind, then the
  mode and owner are checked again.
- A leftover socket is removed only when a short dial gets no answer. If
  something accepts, Listen returns "already in use" and leaves the file.
- Each accepted connection runs in its own goroutine. The peer uid is read
  with `golang.org/x/sys/unix`: `GetsockoptXucred` / `LOCAL_PEERCRED` on
  darwin (the same uid `getpeereid` reports), `SO_PEERCRED` on linux. A
  different uid is dropped with no reply.
- The open line is read one byte at a time and stops at the 4 KiB cap, so
  a client cannot make the server buffer an unbounded first line.
- `Dial` stores the path. Each client method dials with a 2s timeout.
  `SSHAgentFor` and `Status` wait up to 10s for the reply, or until the
  context deadline. `MCP` clears the deadline after the open line so the
  stdio copy can run as long as the client stays connected.
- At most 128 connections are served at once. One more is closed as soon
  as it is accepted, with no reply.
- An `mcp` connection that sends nothing for 15 minutes is closed. The
  launcher (`cv mcp`) connects again on its next request. A shell has no
  idle limit: a terminal may sit for as long as the person likes.
- A reply waits at most 30s for the peer to take it, and so does each
  write on an `mcp` stream.
- `PeerPID(stream)` gives a handler the process on the other end of the
  `mcp` stream it was handed (`LOCAL_PEERPID` on darwin, `SO_PEERCRED` on
  linux, `SIO_AF_UNIX_GETPEERPID` on Windows), or 0. It is for the audit
  log, not for a decision.
- The `shell` op refuses a vault that is not a vault name before the
  handler is called, so nothing else can reach an approval prompt.
- Status with a nil vault list is written as `"vaults":[]`.
- Open lines stay capped at 4 KiB. A status reply may be up to 64 KiB so
  a list of 200 vaults fits.
- Tests fake a different peer uid through `setPeerUIDLookup`. Production
  still reads the real credential.
- Tests bind sockets under `/tmp` so the path stays inside darwin's
  104-byte `sun_path`.

## Open issues

- There is no pairing check in this package. A bad MCP token is the
  handler's problem: `core/mcp` answers the first request on the stream
  with the reason, reads no more, and returns, and the connection closes.
