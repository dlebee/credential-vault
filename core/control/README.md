# control

Routes one plugin's daemon calls into the vault. plugin.wasm asks the app to call a daemon; this package dials the supervisor over the machine's vsock link and forwards the daemon's own JSON-RPC. Channels (raw tool traffic) and `askSecret` are not this package.

```
go test -race -count=1 -tags fakes ./core/control/...
```

Import path: `github.com/dlebee/credential-vault/core/control`.

One router is one vault. It keeps one control connection per plugin, opened on the first call. The open line is `{"plugin":"<id>"}`. Each later line is `{"daemon":"<name>","msg":<json-rpc>}`, which is `spec/wire`. The supervisor routes `msg` to that daemon and wraps the answer the same way.

The engine unwraps the plugin's `daemon` host call and passes the inner request here. This package does not see the outer method.

`Connect` opens the plugin's control connection without a call. The engine calls it at plugin start so the guest agent dials the daemons before the first request.

## API

```go
r, err := control.New(control.Config{
    Machine: machine,          // core/ports/vm
    Port:    control.DefaultPort, // 1031; zero means the same
    Timeout: control.DefaultTimeout,
    MaxInFlight: control.DefaultMaxInFlight,
})
defer r.Close()

err = r.Allow("kubernetes", []string{"kubed"}, func(daemon string, note protocol.Notification) {
    // daemon notifications (no id): progress, and anything the plugin author defined
})

req, _ := protocol.NewRequest(protocol.NumberID(3), "listContexts", nil)
resp, err := r.Call(ctx, "kubernetes", "kubed", req)
// resp.ID is 3 again. A JSON-RPC error from kubed is resp.Error, with err == nil.

r.Lock()   // later Call returns ErrLocked; this one would too if it were still waiting
r.Unlock() // the next Call dials again

r.SetMachine(restarted) // the stopped machine cannot boot again
r.Remove("kubernetes")
```

`Allow`'s daemon list is the keys of that plugin's manifest `daemons` map. `Call` refuses any other name with `ErrUnknownDaemon` and does not dial. An unknown plugin is `ErrUnknownPlugin`.

`Call` assigns a fresh integer JSON-RPC id on the wire so two callers that both used id 3 do not collide. The response carries the caller's id again. Notifications are not matched to a call; they go to the handler passed to `Allow`.

A Go error means the call did not finish. `ErrLocked`, `ErrBusy` (the plugin already has `MaxInFlight` calls waiting), `ErrTimeout`, and `ErrClosed` are the sentinels. A connection failure is wrapped around the dial, read, or write error (`vm.ErrDone`, `vm.ErrReset`, `wire.ErrRefused`, and so on).

`Config.After` is the clock. It is called once per call with the timeout. Closing the channel it returns ends the call. Nil uses `time.NewTimer`.

## Decisions

- The connection is lazy and per plugin. The first `Call` dials. Concurrent first calls share that dial. A dead connection is opened again on a later call. `SetMachine` is how a VM restart is expressed: `Machine` that has stopped does not start, so the engine passes the new one.
- Wire ids are a counter per plugin, starting at 1, and they are not reused after a reconnect. A response that arrives after the caller gave up cannot satisfy a newer call.
- The call budget covers the dial and the wait. The caller's context ends it sooner. `Config.After` is the clock, so a test fires the deadline without sleeping. The default budget is 10 seconds.
- At `MaxInFlight` (default 32) the next call returns `ErrBusy` immediately. It does not queue.
- `Lock` returns `ErrLocked` before a dial, closes the plugin connections, and fails calls that are already waiting. `Unlock` does not dial; the next call does. A locked vault has no live control connection, same as a channel refusing while locked.
- One bad frame from the supervisor (not JSON-RPC, or a request rather than a response or a notification) closes that plugin's connection. The id of a frame we cannot read is unknown, so leaving the stream up would leave a caller waiting until the budget. Callers retry.
- A notification whose daemon is not in the manifest is dropped. A response whose daemon is not the one that was called fails that call.
- A write that finds the connection already dead is tried once more on a new dial, inside the same `Call`. A call that already wrote its request and then loses the connection is not retried: the daemon may have started the method.
- A timeout while waiting for the response abandons that call and leaves the connection up. That includes a timeout observed as the write of that request finishes: the bytes are already on the wire, so the next call uses the same connection. A timeout while the write is blocked closes the connection, because `net.Pipe` (and a peer that has stopped reading) will not unblock a write otherwise. Other calls on that plugin fail with it and the next call dials again. A timeout or a cancelled context while waiting for the write lock skips the write and leaves the connection up.
- Names use the wire rule `[a-z0-9-]{1,63}`. `Allow` refuses anything else and leaves the previous record in place. The router does not parse a manifest; the engine passes the names.
- The handler runs on the plugin's read loop, one notification at a time for that plugin. It must not call back into the router. The notification value is a copy; the handler may keep it.
- Fakes are not imported here. Tests build a supervisor inside `core/fakes/vm` and speak `spec/wire` on the guest vsock port.

## Open issues

- The vault agent listens on `DefaultPort` (1031) and speaks the control open line. The constant stays here so the router does not import the guest package.
- A retried write can run a daemon method twice if the first copy was delivered and the connection then died. Waiting for the response does not retry. Daemon methods that must not run twice have to tolerate that, or the agent has to make the cut visible before the request is read.
- A timed-out call is not cancelled inside the daemon. The late response is dropped. The wire id is not reused, so it cannot complete a different call.
- `ErrBusy` does not wait for a slot. A plugin that bursts past 32 calls gets errors instead of queueing. The engine can retry.
- The handler cannot call `Call` without deadlocking the read loop. If plugin.wasm has to react to a notification by calling a daemon, the engine has to do that on another goroutine after the handler returns.
- A crash between a successful write and the response returns an error to that caller. The next `Call` dials again. `SetMachine` is still required when the whole VM is replaced; dialing the stopped machine returns `vm.ErrDone`.
- There is no global cap on connections, only per plugin in flight. One vault with many plugins is one vsock connection each.
- `askSecret` writes the secret down a channel pipe. It does not go through this router. Audit and log notifications from plugin.wasm are the engine's, not daemon notifications.
