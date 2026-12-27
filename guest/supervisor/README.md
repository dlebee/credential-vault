# supervisor

Runs a vault's plugin daemons as child processes. The vault agent calls this package; it is not a separate program. The logic uses the standard library and unix sockets, so the tests run on macOS. Process-group and parent-death details sit behind build tags.

## API

```go
sup, err := supervisor.New(supervisor.Config{
    Vault: "prod",
    Dir:     "/run/cv",          // absolute; sockets are created under it
    DataDir: "/var/lib/cv/data", // absolute; daemon state. Empty uses <Dir>/data
})
err = sup.Start(ctx, []supervisor.Daemon{{
    Plugin:   "hello",
    Name:     "hellod",
    Path:     "/usr/local/lib/cv/hello/hellod",
    Args:     []string{"--serve"},
    Channels: []string{"api"},
}})
defer sup.Shutdown(ctx)

sup.Send("hello", "hellod", []byte(`{"jsonrpc":"2.0","id":1,"method":"status"}`))
msgs, cancel, err := sup.Subscribe("hello")
path, err := sup.ChannelSocket("hello", "hellod", "api")
```

`New` checks the config and creates no processes. `Start` is once. It returns when each daemon has started listening on its control socket and the supervisor has connected, or when a daemon exits before listening (the restart loop then continues). A daemon that stays up without listening fails `Start` after `ListenWait` (default 5s, `DefaultListenWait`). A second `Start` returns an error. If a later daemon fails to start, the ones already spawned are stopped and the supervisor stays marked started: construct a new one.

`Add` starts more daemons after `Start` (or calls `Start` when nothing has started). `StopPlugin` cancels one plugin's daemons and waits for them to exit, so a live install or remove can add or drop a plugin without shutting the vault down.

`Shutdown` cancels every daemon, sends SIGTERM, then SIGKILL after `KillWait` (default 5s, `DefaultKillWait`), and waits until the daemon goroutines finish or `ctx` ends. A second shutdown is a no-op success once the first has finished.

`Status` is a snapshot sorted by plugin id, then daemon name. The slice is never nil. `Logs` is a copy of that daemon's ring, oldest first, and is never nil. `HasPlugin` is true when `Start` was given any daemon of that plugin.

`Send` writes one JSON object and a newline to the daemon's current control connection. It does not wait for a reply. `Subscribe` returns those replies and any notifications the daemon writes. `ControlSocket` and `ChannelSocket` return the paths.

| Error | When |
|---|---|
| `ErrUnknownPlugin` | `Start` was not given that plugin. |
| `ErrUnknownDaemon` | The plugin is known and the daemon is not. |
| `ErrUnknownChannel` | The daemon is known and the channel is not. |
| `ErrNotConnected` | The supervisor is not connected to the daemon's control socket. |

Names use the wire grammar `[a-z0-9-]{1,63}`: vault, plugin, daemon, and channel.

## Daemon environment

Each child gets a clean environment:

| Variable | Value |
|---|---|
| `CV_VAULT` | `Config.Vault` |
| `CV_CONTROL_SOCKET` | Unix socket the daemon listens on. The supervisor connects and keeps one newline-delimited JSON connection. |
| `CV_DATA_DIR` | `<DataDir>/<plugin>/<daemon>`, created `0700`. Kept across daemon restarts, unlocks and a failed start. Removed only when the plugin is uninstalled (`RemovePlugin`). |
| `CV_CHANNEL_<NAME>_SOCKET` | Unix socket the daemon listens on. `api` becomes `CV_CHANNEL_API_SOCKET`. A hyphen becomes an underscore, so `git-http` becomes `CV_CHANNEL_GIT_HTTP_SOCKET`. |
| `HTTPS_PROXY` | `http://127.0.0.1:<port>` for that daemon alone. The supervisor binds the port when the daemon starts. Identity is the port, not a header. |
| `PATH` | Copied from the supervisor when it contains no NUL or newline. |
| `SSL_CERT_FILE` | Copied from the supervisor when it is set and contains no NUL or newline. Tests point this at the fake internet CA. |
| `CV_HELLO_TEST_SECRET_OUT` | Copied from the supervisor when it is set and contains no NUL or newline. Engine tests set it so Hello can write received `askSecret` bytes to a file the test reads. Production leaves it unset. |

`HTTP_PROXY`, `NO_PROXY`, and `HOME` are not set.

The supervisor never creates a listener at `CV_CONTROL_SOCKET`. It removes a stale control socket and any stale channel socket before each start so the daemon can bind them. After the process starts, it waits with backoff, bounded by `ListenWait` and honouring `ctx`, until it can connect. A readable path is `<dir>/<plugin>/<daemon>/<leaf>`. Darwin's `sun_path` is 104 bytes including NUL, so a path longer than 103 bytes is replaced with `<dir>/<n>`.

## Restart, shutdown, logs

A daemon that exits while the supervisor is still running is restarted. The first delay is `BaseBackoff` (default 200ms, `DefaultBackoff`). Each following delay doubles, up to `MaxBackoff` (default and cap 30s). If the process stayed up for at least that cap, the next delay goes back to the base. `Config.Sleep` is the wait. A cancelled context ends it, and that shutdown is not counted as a restart. Tests pass a `Sleep` that records the delay and returns.

The SIGTERM-to-SIGKILL gap is a real timer (`KillWait`), not `Config.Sleep`. On Unix the child is placed in its own process group and the signal is sent to that group (`kill(-pid)`). A non-positive pid is refused. On Linux the child also gets `Pdeathsig` SIGKILL, so it dies if the supervisor dies. Other systems have no process group.

Stdout and stderr are captured a line at a time into a ring, default 256 lines (`DefaultLogLines`), hard cap 10000. A line longer than 8KiB (`MaxLogLine`) is cut and kept as one line. The oldest line is dropped when the ring is full. A line may contain bytes that are not UTF-8.

## Decisions

- Each daemon listens on `CV_CONTROL_SOCKET` and on each channel socket. The supervisor chooses the paths, passes them in the environment, and connects to the control socket. Channel sockets are dialed by the agent.
- One control connection is current. After a drop the supervisor reconnects. A line that is not a JSON object is skipped. A line longer than `spec/wire.MaxControlLine` closes that connection.
- Each subscriber has a queue of 32. Fan-out waits until every current subscriber takes the line, and that wait blocks the daemon's control read. Replies and notifications are kept for as long as an app control connection is subscribed. A line that arrives with no subscriber is discarded.
- The child environment is replaced, not appended to `os.Environ()`, so a daemon cannot see the supervisor's other variables.
- `SSL_CERT_FILE` and `CV_HELLO_TEST_SECRET_OUT` are copied when set, because tests need the fake internet CA and a Hello secret sink that plugin.wasm cannot reach.
- Socket directories are mode `0700`.
- Each daemon gets its own data directory under the vault data root. The supervisor creates it `0700` and does not delete it on restart or shutdown. `StopPlugin` stops a plugin's daemons and keeps their data: it is what a plugin gets when it is replaced by another version, so an update keeps what the plugin stored. `RemovePlugin` also deletes `<DataDir>/<plugin>` and is reached only through `Uninstall`, when the plugin leaves the vault. `Uninstall` is `RemovePlugin` plus the sign-in the plugin's tool keeps in the shared home: the files are listed in `uninstall.go` for each official plugin id (azure-cli, github-cli, digitalocean, linode, kubernetes), never taken from a manifest, and no link out of the home is followed. A plugin with any other id loses its data folder only: what its tool wrote in the shared home stays. kubelogin's own token cache (`.kube/cache/kubelogin`) is on Kubernetes' list, not Azure CLI's, so it stays when only Azure CLI is removed. `UninstallOthers` does it for every plugin that is not on a list.
- No daemon gets a socket to another plugin. Plugins reach each other only through the integration socket (`CV_INTEGRATION_SOCKET`), for calls both manifests declare.

## Open issues

- A clean exit uses the same backoff as a crash. There is no separate "exited on purpose" path.
- Each daemon gets its own `127.0.0.1` proxy listener. The agent takes that listener with `TakeProxyListener` and serves it. `Config.Proxy` is ignored.
- `HOME` is unset. A daemon that writes under `$HOME` has nowhere to write.
- A line that arrives while nobody is subscribed is discarded. There is no replay. After shutdown begins, a send still waiting is abandoned so the daemon read loop can finish.
- A failed `Start` leaves `started` set. Call `New` again.
- `Shutdown` uses the real clock for `KillWait`. `Config.Sleep` only covers the restart delay.
- Control and channel sockets are created by the daemon, so their mode is the daemon's umask.
