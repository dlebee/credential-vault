# wasmhost

Runs one `plugin.wasm` inside the credential-vault app. This is the sandbox from lab e20: our own host on wazero v1.9.0, speaking the Extism ABI, so a plugin built with the Extism PDKs (Rust, Go, TypeScript) loads here. Extism's Go SDK is not a dependency.

```
go test -race -count=1 ./core/wasmhost/...
```

Import path: `github.com/dlebee/credential-vault/core/wasmhost`.

The guest exports `start`, `stop`, `ui`, and `merge`. To ask the app for something it calls `cv`. That call carries one JSON-RPC message from `spec/protocol` (`daemon`, `export`, `askHost`, `store`, `audit`, `log`). The app's `HostHandler` writes the reply. This package does not open a channel, draw a screen, or decide whether the request is allowed.

## API

```go
p, err := wasmhost.Load(ctx, wasm, wasmhost.Limits{
    Host: func(ctx context.Context, req json.RawMessage) (json.RawMessage, error) {
        msg, err := protocol.Decode(req)
        if err != nil {
            return nil, err
        }
        // A request gets a JSON-RPC response. audit and log are notifications:
        // return nil, nil.
        return json.RawMessage(`{"jsonrpc":"2.0","id":1,"result":{}}`), nil
    },
})
defer p.Close()

view, err := p.Call(ctx, "ui", json.RawMessage(`{"kind":"open"}`))
```

`Load` copies the wasm bytes, compiles them, and instantiates the plugin. `Call` runs one of `start`, `stop`, `ui`, or `merge`. `params` is that method's object from `spec/protocol` (`stop` may be empty). The result is the plugin's result object. `Close` releases the runtime and is safe to call twice.

`Limits` is the sandbox and the callback. A zero numeric field uses the default.

| Field | Default | Meaning |
|---|---|---|
| `MaxPages` | 2048 (128 MiB) | Cap on each linear memory, in 64 KiB pages. At least 16 (the kernel's minimum), at most 65536. |
| `MaxInput` | 1 MiB | Cap on `Call` params and on the message the plugin sends through `cv`. |
| `MaxOutput` | 1 MiB | Cap on the plugin result and on the host reply. |
| `Host` | nil | Answers `cv`. Nil is legal until the plugin calls `cv`, which then fails that call. |

`Sum` is the SHA-256 of the bytes passed to `Load`. That digest is the compile-cache key.

A cancelled `ctx` passed to `Call` returns before the guest runs, and the plugin stays usable. A deadline that fires during the guest call stops it with `context.DeadlineExceeded` and closes that instance. The next `Call` reports that the plugin stopped. Load it again. `Load` itself honours `ctx`, including a guest `_initialize` that does not return.

`HostHandler` runs inside the guest call, on the same goroutine. It must return when `ctx` is done. It must not call `Call` on the same `Plugin`; that returns "a call is already running".

## What the guest sees

Plugins import `cv` from `extism:host/user` as `(i64) -> i64`. Both values are offsets into the Extism kernel, and `length(offset)` is the byte length. That is how the PDKs encode the spec's `cv.host(ptr, len) -> (ptr, len)`. The plugin does not pass a pointer into its own memory.

The other imports are the Extism kernel forwards (`alloc`, `load_u8`, `input_load_u8`, `output_set`, `var_get`, …), plus the ones the TypeScript PDK links even when Hello never calls them: `config_get`, `get_log_level`, the `log_*` functions, and `http_*`. `http_request` fails the call. `config_get` returns no value. Logs are discarded.

Go and TypeScript plugins also import `wasi_snapshot_preview1`. Those functions are present so the module can link. No directory is preopened, no socket is listening, and stdin, stdout, and stderr are discarded. `clock_time_get` is wazero's fake clock (it starts at 2022-01-01 and advances 1 ms per read). `nanosleep` returns without sleeping. Neither clock reads the host clock.

A guest that traps, grows past `MaxPages`, or passes a wild pointer to `cv` or to `load_*` / `store_*` makes `Call` return an error. The process keeps running.

## Decisions

- One runtime per plugin. Closing one, or a timeout that closes it, does not affect the others. The page cap is a runtime setting, so each plugin can have its own.
- Compiled machine code is cached in the process, keyed by the SHA-256 of the wasm bytes. wazero's cache hashes those bytes with SHA-256 too, and mixes in the close-on-context flag, which is always on. The page cap is applied at instantiation, so the same bytes under two caps still hit the cache. A module that fails to compile is not cached. The cache is not written to disk and is not evicted.
- The Extism kernel (v1.7.0, 3474 bytes, copied from lab e20) is embedded. Plugin bytes move through it. The kernel's own memory is capped separately at `MaxPages`, so a plugin and its kernel can each use that many pages.
- `start` and `stop` often return no bytes from an Extism PDK. An empty result is accepted as `{}`. `ui` must be a JSON object. `merge` must be `{contentBase64}`.
- Before `Host` is called, the message has to fit `MaxInput` and `protocol.Decode` has to accept it as a request or a notification. The reply to a request has to fit `MaxOutput` and decode as a response. A notification's handler returns nil. This package does not call `CheckPluginRequest`. Lab e20's Hello plugin sends `daemon` with an inner call of only `{"method":"status"}`, which that check refuses, and the round trip still has to work. The app decides what the message means.
- Vars set by the plugin are copied into the host. One value may not exceed `MaxInput`, one name 256 bytes (`MaxVarKey`), and a plugin keeps at most 1024 values (`MaxVars`). Names and values together may not exceed the page budget. That stops a guest from using `var_set` to grow the Go heap past the wasm cap.
- wazero v1.9 has no error result on a host function. A host-side failure panics with an error value. wazero recovers that panic and `Call` returns it. Public functions do not panic on bad input: an empty module, a bad limit, a bad pointer, or a trap comes back as an error, and a later `Load` still works.
- `Call` allows one invocation at a time on a plugin. Concurrent calls need separate `Load`s. Tests run the lab's compiled Hello plugins (Rust, Go, TypeScript) and the hostile Go plugin from `testdata`. Those files are copied, not rebuilt.

## Open issues

- The kernel is still Extism's binary. Replacing the allocator with Go is a later choice, as lab e20 left it.
- wazero is pinned to v1.9.0 because that is the version lab e20 measured. A newer wazero can return errors from host functions, which would remove the recovered panic. Trap text today includes wazero's "recovered by wazero" line and a wasm stack.
- `spec/protocol` has no `askSecret` type yet. A well-formed JSON-RPC envelope is still delivered to `Host`. The handler can accept it when the protocol grows.
- Denied `askHost`, an unknown daemon, and a store miss are the handler's responses. This package only checks the envelope.
- `config_get` does not free the key offset, matching the lab host. A plugin that calls it in a loop holds those kernel allocations until the page cap.
- WASI still exports `sock_accept` and the other preview1 socket calls. Nothing is listening, and the hostile plugin's dial does not import them. A later guest that imported `sock_*` would still have no preopened listener. There is no separate socket switch beyond that.
- A trap fails that call. The instance stays usable unless wazero closed it. A timeout always closes it, and the plugin has to be loaded again.
- The compile cache lives for the process. A long-running app that loads many different plugins keeps every compiled body.
- The fake WASI clock is not injectable. Tests bound guest loops with the `Call` context, not with that clock.
