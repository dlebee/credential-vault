# spec/protocol

`cv.plugin.v1` is the JSON-RPC 2.0 conversation between the credential-vault app and `plugin.wasm`. This package encodes and decodes those messages. It does not run a plugin, open a channel, or draw a screen.

Import path: `github.com/dlebee/credential-vault/spec/protocol`.

```
go test -race ./spec/protocol/...
```

Channels are raw pipes and never carry these messages. The vault agent's own wire format (the `{"plugin":...}` hello line, the `{"daemon","msg"}` wrapper, newline-delimited JSON) is not this package.

## API

### Protocol id

`ParseID` splits an id such as `cv.plugin.v1` into a name (`cv.plugin`) and a major version (`1`). `Supports` reports whether this build speaks that id. A malformed id is not supported. This build speaks only `cv.plugin.v1` (`ProtocolID`).

### Envelopes

`Decode` reads one message and returns a `Message` whose kind is a request, a notification, or a response. `DecodeRequest`, `DecodeNotification`, and `DecodeResponse` do the same and fail when the kind is wrong.

| Type | Required | Refused |
|---|---|---|
| `Request` | `jsonrpc`, `id`, `method`; `params` optional | null id, missing id |
| `Notification` | `jsonrpc`, `method`; `params` optional | any `id`, including null |
| `Response` | `jsonrpc`, `id`, and exactly one of `result` and `error` | both, or neither |

`id` on a request is a JSON string or an integer. No fractions, exponents, or leading zeros. A response id may also be JSON null, for a reply to a message whose id could not be read. `NumberID`, `StringID`, and `NullID` build those values.

`params`, when present, is a JSON object or array. Typed methods below require an object. `stop` is the only app method that also allows omitted params.

`NewRequest`, `NewNotification`, `NewResult`, and `NewErrorResponse` build messages. `NewError` builds an error object. Standard codes are `CodeParseError` (-32700), `CodeInvalidRequest` (-32600), `CodeMethodNotFound` (-32601), `CodeInvalidParams` (-32602), and `CodeInternalError` (-32603). `IsServerError` reports the reserved range -32099 through -32000.

Decoding refuses unknown fields, duplicate keys, trailing data, batches, nesting deeper than `MaxJSONDepth`, and messages larger than `MaxMessageBytes` (1 MiB). `json.Unmarshal` on a `Request`, `Notification`, `Response`, or typed params value is the same strict decode. `Validate` checks the semantic rules for a value built in Go.

### Methods the app calls on plugin.wasm

`CheckAppRequest` accepts only these methods and validates the params. `DecodeStart`, `DecodeStop`, `DecodeUI`, and `DecodeMerge` do the same for one request. The `Decode*Params` functions take the params object alone, which is what an Extism export sees when the host has already unwrapped the envelope.

| Method | Params | Success result |
|---|---|---|
| `start` | `StartParams` | `StartResult`, `{}` |
| `stop` | `StopParams`, `{}` or omitted | `StopResult`, `{}` |
| `ui` | `UIParams` | `UIResult`, a JSON object |
| `merge` | `MergeParams` | `MergeResult`, `{contentBase64}` |

`Response.DecodeResult` unmarshals a success result into one of those types. A failure response returns its `Error`.

### Methods plugin.wasm calls on the app

`CheckPluginRequest` accepts `daemon`, `export`, `askHost`, `addTool`, and `store`. `CheckPluginNotification` accepts `audit` and `log`, which have no id and no reply.

| Method | Params | Success result |
|---|---|---|
| `daemon` | `DaemonParams` | `DaemonResult`, the daemon's JSON result |
| `export` | `ExportParams` | `ExportResult`, `{}` |
| `askHost` | `AskHostParams` | `AskHostResult`, `{}` |
| `addTool` | `AddToolParams` | `AddToolResult`, `{}` |
| `store` | `StoreParams` | `StoreResult` |
| `audit` | `AuditParams` | none (notification) |
| `log` | `LogParams` | none (notification) |

`DecodeContent` decodes a `contentBase64` field (standard padded base64, at most `MaxContentBytes` decoded).

## Examples

`hello` as base64 is `aGVsbG8=`.

### start

Sent when a vault unlocks. `ca`, `cert`, and `key` are file paths, all set or all omitted. `variables` maps a name to the user's values.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "start",
  "params": {
    "vault": "prod",
    "channels": {
      "api": {
        "address": "https://127.0.0.1:41020",
        "ca": "~/.cv/channels/prod/hello/api/ca.pem",
        "cert": "~/.cv/channels/prod/hello/api/client.pem",
        "key": "~/.cv/channels/prod/hello/api/client.key"
      }
    },
    "variables": {
      "hosts": ["github.com"]
    }
  }
}
```

```json
{"jsonrpc": "2.0", "id": 1, "result": {}}
```

### stop

Sent when a vault locks. Params may be omitted.

```json
{"jsonrpc": "2.0", "id": 1, "method": "stop", "params": {}}
```

```json
{"jsonrpc": "2.0", "id": 1, "result": {}}
```

### ui

`kind` is `open`, `click`, `submit`, `file`, `select`, or `notify`. The result is the next component tree. This package keeps that tree as JSON; `spec/components` checks the components.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "ui",
  "params": {"kind": "click", "id": "check"}
}
```

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "result": {"stack": [{"text": {"value": "Hello"}}]}
}
```

The other kinds:

```json
{"kind": "open"}
{"kind": "submit", "id": "demo-form", "values": {"name": "lab", "count": 2, "hosts": ["a", "b"]}}
{"kind": "file", "id": "import", "name": "kubeconfig", "contentBase64": "aGVsbG8="}
{"kind": "select", "id": "clusters", "rows": ["aks-prod"]}
{"kind": "notify", "name": "checkDone", "values": {"text": "pong"}}
```

`open` may carry an id and otherwise has no payload. `submit` values are strings, JSON numbers, or lists of strings. `file` sends the file name and its bytes. `select` sends the selected row ids; `[]` means the selection was cleared. `notify` is sent when a daemon notification arrives: `name` is the daemon method and `values` is that notification's params object. A plugin returns its busy view at once, starts slow work in its daemon, and the daemon notifies when done.

### merge

The app passes each vault's copy of a shared export. The plugin returns the merged file.

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "method": "merge",
  "params": {
    "files": {
      "prod": "aGVsbG8=",
      "dev": "aGVsbG8="
    }
  }
}
```

```json
{"jsonrpc": "2.0", "id": 4, "result": {"contentBase64": "aGVsbG8="}}
```

### daemon

`call` is a complete request. The method inside it (`listContexts`, `status`, …) belongs to the plugin author.

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "method": "daemon",
  "params": {
    "daemon": "kubed",
    "call": {"jsonrpc": "2.0", "id": 3, "method": "listContexts"}
  }
}
```

```json
{
  "jsonrpc": "2.0",
  "id": 3,
  "result": {"contexts": ["aks-prod", "aks-staging"]}
}
```

### export

`name` is a relative path under the plugin's export directory.

```json
{
  "jsonrpc": "2.0",
  "id": 5,
  "method": "export",
  "params": {"name": "kube/prod.config", "contentBase64": "aGVsbG8="}
}
```

```json
{"jsonrpc": "2.0", "id": 5, "result": {}}
```

The app refuses `export` from the Git plugin: Git's config is never plugin-written text.

### gitConfig

Only the official Git plugin may call it. The plugin hands over data, never git config text: the channel token, host rows and the signing key. The app adds the vault, the git channel address and its helper path, checks every value (strict character sets, no line breaks), renders `<vault>.gitconfig` and the shared `config` itself, and checks both again before moving them into place. Unknown fields are refused.

```json
{
  "jsonrpc": "2.0",
  "id": 7,
  "method": "gitConfig",
  "params": {
    "local": "0f3a…",
    "hosts": [{"patterns": ["github.com", "*.visualstudio.com"],
               "urls": [{"prefix": "https://org.visualstudio.com/", "host": "org.visualstudio.com"}]}],
    "signing": {"public": "ssh-ed25519 AAAA… work@prod", "sign": true}
  }
}
```

```json
{"jsonrpc": "2.0", "id": 7, "result": {}}
```

### askHost

The host is a concrete address, not a URL and not a wildcard. `{}` means the user approved it.

```json
{
  "jsonrpc": "2.0",
  "id": 6,
  "method": "askHost",
  "params": {
    "host": "aks-prod.eastus.azmk8s.io",
    "reason": "Allow cluster aks-prod"
  }
}
```

```json
{"jsonrpc": "2.0", "id": 6, "result": {}}
```

### addTool

`tool` is an optional tool named in the plugin manifest. `{}` means the tool was installed.

```json
{
  "jsonrpc": "2.0",
  "id": 8,
  "method": "addTool",
  "params": {"tool": "kubelogin"}
}
```

```json
{"jsonrpc": "2.0", "id": 8, "result": {}}
```

### store

`op` is `get`, `set`, or `delete`. `set` includes `value`. `get` and `delete` do not. A get result carries `value`; a set or delete result is `{}`.

```json
{"jsonrpc": "2.0", "id": 7, "method": "store", "params": {"op": "set", "key": "theme", "value": "dark"}}
{"jsonrpc": "2.0", "id": 7, "method": "store", "params": {"op": "get", "key": "theme"}}
{"jsonrpc": "2.0", "id": 7, "method": "store", "params": {"op": "delete", "key": "theme"}}
```

```json
{"jsonrpc": "2.0", "id": 7, "result": {"value": "dark"}}
```

### audit

A notification. There is no reply.

```json
{
  "jsonrpc": "2.0",
  "method": "audit",
  "params": {
    "event": "added cluster aks-prod",
    "fields": {"cluster": "aks-prod"}
  }
}
```

### log

A notification. `level` is `debug`, `info`, `warn`, or `error`.

```json
{
  "jsonrpc": "2.0",
  "method": "log",
  "params": {"level": "info", "message": "refreshing kubeconfig"}
}
```

## Decisions

- One JSON value per call. A batch (a top-level array) is refused. The app never guesses at a message it cannot fully read.
- Unknown fields and duplicate keys are refused at every object, including nested ones. `jsonrpc` must be the string `"2.0"`.
- A response has exactly one of `result` and `error`. JSON null is a real result (`"result": null`) and is not the empty object. `start`, `stop`, `export`, and an approved `askHost` succeed with `{}`.
- `Decode` accepts any method name, because `daemon.call` carries the daemon's own methods (`listContexts`, and also a daemon notification such as `progress`). `CheckAppRequest`, `CheckPluginRequest`, and `CheckPluginNotification` are what enforce the `cv.plugin.v1` method set. `audit` and `log` are notifications: a message that has an id is a request, even when its method is `log`.
- `daemon.call` is a full request (`jsonrpc`, `id`, `method`). The sketch in the manifest spec that shows only `{"method":"listContexts"}` is refused.
- `ui` results stay `json.RawMessage`. An object is required. Component names, props, depth, and the id grammar of the tree are `spec/components`'s job. `{}` is structurally valid here.
- Submitted form values are a string (empty is a cleared field), a finite JSON number, or a list of strings. Booleans and objects are refused; the component set has no toggles.
- Which `ui` fields are present depends on `kind`. A click cannot also carry `values` or `rows`. `select` uses `rows`, and an empty list means the selection was cleared. `notify` uses `name` (the daemon method) and `values` (the notification params object); it does not use a component id.
- Vault, daemon, and channel names are lowercase slugs (`prod`, `kubed`, `kubectl`): `^[a-z][a-z0-9-]{0,62}$`. Omitted `channels` and `variables` mean none. Encoding writes them as `{}`.
- A channel's `ca`, `cert`, and `key` are paths. They are all set for a TLS channel and all omitted otherwise. A unix or plain tcp channel sends only `address`.
- `contentBase64` is standard base64 with padding. `DecodeContent` rejects unpadded and non-canonical input. One decoded value is at most 512 KiB, and the whole message is at most 1 MiB. An empty string is an empty file.
- An export `name` is a relative path (`kube/prod.config`). `/…`, `~…`, backslash, and any `.` or `..` segment are refused. The app still prefixes the plugin directory; this package does not look at the disk.
- `askHost` `host` is a concrete address (`aks-prod.eastus.azmk8s.io`, `10.0.0.5:6443`). A URL (`https://…`) and a wildcard are refused. The reason is one line, shown in the approval dialog.
- `store` remembers small strings (at most 64 KiB), not files. `get` and `delete` must not include `value`. `set` must, and the value may be empty.
- `audit` `fields` is a string-to-string map. `log` messages may contain newlines; the other free-text fields may not contain control characters.
- The protocol id has a major version and no minor. `cv.plugin.v2` parses and `Supports` returns false. A new optional field can stay on v1; a breaking change is a new major.
- `encoding/json` escapes `<`, `>`, and `&` as `\u003c`, `\u003e`, and `\u0026` when `json.Marshal` compacts a `MarshalJSON` result. The value is unchanged. There is no `fakes` build tag: this package only encodes and decodes.

## Open issues

- `spec/components` does not exist in this module yet, so a ui result is not checked against the component set. A later package should refuse unknown components; this one will keep returning the raw object.
- Denied `askHost`, an unknown daemon, a store miss, and an export the manifest did not declare have no error codes here. Those belong to the app. The standard codes and the -32000..-32099 range are the ones to use.
- A missing store key could be an error response or `{"value":""}`. Both are representable. The app has to choose.
- The plan talks about a protocol minor when new components arrive. The id string has no minor. `ParseID` would have to grow if one is added.
- Extism's sketches pass `start` / `ui` / `merge` params into an exported function, and also describe `cv_call` as one JSON-RPC message. Both shapes are supported: `Decode` for the message, `DecodeStartParams` and the other `Decode*Params` functions for the unwrapped object.
- Daemon `progress` notifications decode as generic notifications and fail `CheckPluginNotification`. They are the daemon's own methods, carried inside `daemon.call`, not methods of `cv.plugin.v1`.
