# wstest

Test-only WebSocket transport for Playwright. Compiled only with
`-tags fakes`. A release build never links this package.
`scripts/check-nofakes.sh` proves that.

The server binds `127.0.0.1` only, serves UI files from a directory, and
upgrades `/bridge` to a WebSocket that speaks `cv.ui.v1`. Other origins
are refused. An empty `Origin` is allowed so a non-browser test client
can connect.

```bash
go test -race -count=1 -tags fakes ./core/bridge/wstest/
sh core/bridge/wstest/scripts/check-nofakes.sh
```

## API

```go
s, err := wstest.Start(wstest.Config{Bridge: b, UIDir: dir})
s.URL()  // http://127.0.0.1:<port>
s.Close()
```

`Start` calls `Bridge.Attach` with the server as the transport.

## Decisions

- Standard library only: the handshake and frames are written here.
- Fragmented frames are refused. One text frame is one bridge message.
- The listener is `127.0.0.1:0`. The host header must be loopback.

## Open issues

- One WebSocket is enough for Playwright. Extra connections share the
  same bridge; a reply is written to every open socket.
