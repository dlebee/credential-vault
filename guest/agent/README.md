# agent

The program inside the vault. `Serve` accepts connections on a `net.Listener` the caller provides. In the VM that listener is virtio-vsock (`ListenVsock`). Tests pass a unix listener. The first line of each connection says what it is. Disk unlock and vsock listen are behind small OS-specific files; the tested code does not call Linux-only syscalls.

The agent routes plugin traffic through `guest/supervisor`. It does not start daemons itself.

## API

```go
ag, err := agent.New(agent.Config{
    ToolsDir:   "/usr/local/lib/cv/tools", // absolute
    Supervisor: sup,                       // vault name comes from the supervisor
    Unlocker:   agent.LUKS{Device: "/dev/vda", Name: "cvdata", MountPoint: "/root"},
})
ln, err := agent.ListenVsock(agent.DefaultVsockPort) // 1031, Linux only
err = ag.Serve(ctx, ln)
```

`Serve` runs until `ctx` is cancelled or the listener fails. Cancelling `ctx` closes the listener, closes in-flight connections, and waits for them. A nil agent or a nil listener is an error. Call `Serve` once per agent.

`Config.Vault` may be empty, in which case status reports the supervisor's vault. When both are set they must match. `MaxToolBytes` defaults to 256MiB and a larger value is brought down to that. A negative limit is refused.

## First line

The first line is one JSON object, at most `spec/wire.MaxOpenLine` bytes. Duplicate keys, trailing data, and a non-object are `error malformed`. A line with `op` is an app request even when it also names a plugin (`daemon` and `stop`).

### Plugin connection

A line with `plugin` is a `spec/wire` open.

| Open | Result |
|---|---|
| `{"plugin":"<id>"}` | Control connection. The reply is `ok`. Later lines are `{"daemon","msg"}`. `msg` is written to that daemon's control socket. Lines the daemon writes come back wrapped the same way. |
| `{"plugin","daemon","channel"}` | The agent dials that daemon's channel socket (2s), replies `ok`, then `wire.Splice` until both sides finish. |
| Unknown plugin, daemon, or channel | `error unknown plugin`, `error unknown daemon`, or `error unknown channel`. |
| Plugin plus only one of daemon or channel | `error invalid open`. |
| Name outside `[a-z0-9-]{1,63}` | `error invalid name`. |

A control message the daemon cannot take becomes a JSON-RPC error on the same connection, and the connection stays up. The object is `{"jsonrpc":"2.0","id":<same id>,"error":{"code":-32000,"message":"..."}}`. The message is `unknown daemon` or `daemon not connected`. A notification (no `id`) gets no reply. Several app control connections can be open; each dials the daemons it talks to and receives that daemon's lines on its own connection.

### App request

A line with `op` is the app's own call. Unknown fields are `error invalid request`.

| Request | Reply |
|---|---|
| `{"op":"unlock","key":"<standard base64>"}` | `ok` after `Unlocker.Unlock`. The key is zeroed once `Unlock` returns. Empty, or base64 that is not `StdEncoding.Strict`, is `error invalid key`. |
| `{"op":"tool","name","sha256","size"}` then exactly `size` bytes | `ok` after the file is installed. `sha256` is 64 hex digits. `size` is a decimal integer with no leading zero. Optional `kind`, `member`, `plugin`, `version`, `entry`, `file`, and `launcher` unpack archives, RPMs, and wheels. |
| `{"op":"wheel","name","file","sha256","size"}` then exactly `size` bytes | `ok` after an extra wheel is stored next to the tool. |
| `{"op":"runtime","name","version","package","sha256","size"}` then exactly `size` bytes | `ok` after one runtime RPM is unpacked into the layer. |
| `{"op":"runtime-ready","name","version","deps","post"}` | `ok` after the layer is marked current and the overlay root is rebuilt. `post` may include `ca-extract`. |
| `{"op":"exec","argv"}` | `{"code","output"}` after the tool runs. Combined output is at most 4 KiB. |
| `{"op":"status"}` | One JSON object (not `ok` / `error`): `vault`, `unlocked`, `tools`, `daemons`. |
| `{"op":"daemon","plugin","name","sha256","size"}` then exactly `size` bytes | `ok` after the binary is installed at `<DaemonsDir>/<plugin>/<name>`. Same checksum rules as a tool. |
| `{"op":"start","daemons":[{"plugin","name","channels"}]}` | `ok` after the supervisor starts (or adds) those daemons from the daemons directory. |
| `{"op":"stop","plugin"}` | `ok` after that plugin's daemons are stopped. What the plugin stored stays: an update sends this. |
| `{"op":"remove","plugin"}` | the plugin leaves the vault: its daemons are stopped, its data folder and its tool's sign-in in the shared home are deleted. The sign-in files are a fixed list for each official plugin id; a plugin with another id loses its data folder only. `ok`, then `{"removed":[ids]}`: what something was deleted of. An error when something could not be deleted. |
| `{"op":"remove-others","plugins":[ids]}` | the same for every plugin that is not in `plugins`. |

Tool names are `[a-z0-9-]{1,63}` and must not start or end with `-`. The file is written to `name.part` in the tools directory (mode `0700`), hashed, set to mode `0755`, and renamed into place. A bad checksum, a short body, or a size above the limit removes the partial and leaves an existing file of that name as it was. The reasons are `checksum mismatch`, `short tool body`, `tool too large`, `invalid checksum`, and `invalid tool name`.

`status` lists tool names sorted, and one daemon entry from the supervisor including the last 50 log lines. `tools` and `daemons` are arrays, empty rather than null.

Other errors from unlock or install are one line, spaces instead of newlines, at most 200 bytes, sent as `error <reason>`.

## Disk and vsock

`Unlocker` opens the encrypted disk. `key` is valid only until `Unlock` returns; an implementation that keeps it must copy it during the call.

`LUKS` checks its configuration on every OS: the device and mount point are absolute paths, the mapper name is one token of letters, digits, `.`, `_`, or `-` (not starting with `-` or `.`), and the key is 1 to 4096 bytes. A nil context is an error. On Linux, `Unlock` then runs `cryptsetup luksOpen --batch-mode --key-file=-` and `mount -o nosuid,nodev`. If the mount fails, it runs `luksClose`. On other systems a valid configuration returns `luks: not supported on this os`.

`ListenVsock` rejects port 0 everywhere. On Linux it binds `AF_VSOCK` with raw socket syscalls, CID any, close-on-exec, and non-blocking fds registered with the runtime poller. `net.FileListener` is not used: it calls `getsockname`, and the vault kernel returns `EAFNOSUPPORT` for `AF_VSOCK`. Close wakes `Accept` and `Read`; deadlines work. On other systems `ListenVsock` returns an error.

## Decisions

- Control and channel routing follow the rewrite spec: each daemon listens on its control socket and on each channel socket. The supervisor chooses the paths. When a plugin control connection from the app opens, the agent dials every daemon of that plugin (retrying until each listens, bounded at 5s) and forwards newline-delimited JSON-RPC both ways. A later send still reconnects after a daemon restart.
- Each daemon has its own loopback HTTPS proxy port. The agent takes that listener from the supervisor after start, and `ServeProxy` labels every CONNECT on that port as that daemon. `Proxy-Authorization` is ignored and stripped. Labels are honest accounting inside one vault, not a boundary between plugins: plugins in one vault trust each other by design, and a process that can open another daemon's port is labelled as that port's daemon.
- The `ok` on a control connection is written before the first daemon dial, so `ok` is not mixed into a control frame.
- Daemon replies and notifications on an open control connection are written as they arrive. If the app stops reading, that write blocks and the agent stops reading the daemon, so a slow reader holds the daemon up and the lines stay in order.
- Writes of control frames on one app connection are serialized. `spec/wire.Encoder` is not safe for concurrent use.
- Channel splice counts are discarded. The app records the audit on its side.
- A tool install holds one mutex for the whole body read, so two installs cannot rename over each other.
- The guest clock is not set on unlock. The previous agent accepted a unix time with the key. This protocol is only the key.
- LUKS2 via `cryptsetup` is what the rewrite plan calls for. The old lab opened a plain dm-crypt mapping with ioctls. Those ioctls stay out of the tested code.
- Runtime layers unpack with the old app's `rpmx` (pure Go, no scriptlets). Overlay order puts dependents above their dependencies. Checks chroot into that overlay. Launchers are `#!/run/cv/cvexec` scripts. `/init` is copied to `/run/cv/cvexec` because a hard link cannot cross onto the `/run` tmpfs.
- RPM unpack is linux-only. Darwin builds of this package use stubs so plugin tests compile without `klauspost/compress` in the plugin module.
- Fake tests may push stand-in bytes with a `kind` set. Unpack then stores the bytes as a binary so those tests still see a file of that name.
- Wheel install unzips hashed wheels into a site directory and writes a cvexec launcher. It does not run pip. The launcher uses `python3.12 -m`, not `-I`, so `PYTHONPATH` is kept.

## Open issues

- `ListenVsock` is proven by `make -C apps/macos/vz vmtest`, which boots the real guest kernel and talks to the agent on 1031.
- A volume that is not LUKS2 fails in `luksOpen`.
- Unlock does not set the guest clock. The guest process starts `ServeProxy` on the HTTPS_PROXY address; unlock itself does not.
- `DefaultVsockPort` is 1031 so it matches `core/channels.SupervisorPort` and `core/control.DefaultPort`.
- Splice byte counts are not written to an audit log here.
- A client that stops reading control frames can stall that connection's writer until the connection closes.
- After a successful rename, an error syncing the tools directory is ignored.
- A `tool` or `daemon` request that fails before the body is read still consumes `size` bytes, so a vsock/pipe client that writes the body before reading the reply does not deadlock.
- A name ending in `.part` cannot be a tool name, so a leftover partial is not listed in status.
- Overlay generations are not unmounted after a later rebuild. A long-lived vault that installs many plugins can accumulate mounts.
- `finishWheel` defaults the module to `linodecli` when `entry` is empty.
- `LUKS.Unlock` against a real volume is covered by the headless vault boot (`core/toolcheck` vmtest), not by a unit test in this package.

## Shell

The `shell` op (`{"op":"shell","cols":80,"rows":24}`) replies `ok` and then carries `spec/wire` shell frames. On Linux it runs `bash --norc -i` on a new pseudo-terminal, chrooted into the assembled tool root, with the tools on `PATH` and an `HTTPS_PROXY` whose traffic carries the egress identity `cv-shell` (the vault's rules apply). It needs the `shell` runtime layer. A hangup sends SIGHUP. Off Linux the op is a line echo used by tests on a development machine.
