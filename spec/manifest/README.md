# manifest

`spec/manifest` parses and validates a credential-vault plugin manifest (`cvplugin.yaml`).

The manifest is the plugin's identity, the files in its GitHub release, the daemons and tools it runs, and the crossings the user approves: channels, network rules, and export names. This package does not download releases, resolve tool ranges, or write export files. It checks the document and fills placeholders once the caller knows the vault and the user's variable values.

## API

```go
m, err := manifest.Parse(data)
err = m.CheckTag(tag)
names, err := m.ExpandExports(vault, m.ID, vars)
rules, err := m.ExpandStaticRules(vars)
```

`Parse` reads one YAML document and validates it. `Validate` is the same checks without decoding, for a manifest built in code. `CheckTag`, `ExpandExports`, and `ExpandStaticRules` validate again before they do their work.

`vars` maps each declared variable to the user's values. A list variable is one entry per value. A variable that is not a list must have exactly one value. Values are checked against the variable's type, its pattern, and its choices when `custom` is false. A value substituted into an export must be a single path segment.

`{{vault}}` and `{{plugin}}` are built in. `ExpandExports` takes the vault name and the plugin id (`plugin` must equal `ID`). `ExpandStaticRules` fills `{{plugin}}` from `ID`. It has no vault argument, so a static rule that uses `{{vault}}` is refused there.

An empty static list expands to a nil slice. A list variable with no values drops only the templates that use it.

## Decisions

The decoder is `gopkg.in/yaml.v3` with `KnownFields`. Before that decode, the node tree is walked. The walk refuses a second document, anchors, aliases, explicit tags (`!!str`, `!custom`, and anything with a tag style), and merge keys (`<<` or tag `!!merge`). Unknown keys fail in that walk with a path such as `daemons[kubed].channels[kubectl].purpose`, so the name is not only the Go type's field error. Duplicate keys are refused. Nesting deeper than 16 and a document larger than 1 MiB are refused. A panic inside the YAML decoder becomes an error.

Versions and ranges must be YAML strings. `version: 1.10` is a float and is refused, which is why the spec asks authors to quote them. `manifest` must be the integer `1`, not the string `"1"`.

Plugin `version` is semver (`major.minor.patch`, optional pre-release and build) without a leading `v`. The release tag is `v<version>`, or `<path>/v<version>` when `path` is set. `path` is a relative folder: no leading slash, no `.` or `..` segment.

`minApp` is optional: the oldest Credential Vault release the plugin works with, a semver without a leading `v` (`minApp: "0.9.0"`). Set it when a release calls a host method or relies on behaviour that older apps lack. An app older than `minApp` refuses to install the release, or update to it, with a message asking to update Credential Vault first. A development build of the app (version `dev`) skips the check. Leave it out when the plugin works with every app; note that apps before 0.9.0 do not know the field and refuse the manifest as an unknown key.

`id`, tool names, daemon names, channel names, and `suggest` match `[a-z0-9-]` and do not start or end with a dash. Variable names are a letter followed by letters or digits. `vault` and `plugin` cannot be declared.

`repository` is exactly `github.com/owner/repo`. Owner and repo follow GitHub's shape. A trailing `.git` and a URL or an extra path segment are refused.

A tool is either a range string or a mapping. The short form is stored in `Version`. A range is whitespace-separated constraints with the operator attached (`>=1.36 <1.40`, `^2.1`, `3.4.1`). `!=` is refused. Ranges are checked for syntax only. `url` and `sha256` are a pair, `sha256` is 64 hex digits with no prefix, the URL is `https` with no user info, and the version must be exact. `from` and `url` cannot both be set. `from` is `source:locator`; `github:owner/repo` is checked like a repository, `azl3:<package>` is an Azure Linux 3 RPM name, and other sources (`pypi:`) only have to be a single token.

A long-form tool may also set `asset` and `checksum` (GitHub file-name patterns), `kind` (`binary`, `tar.gz`, `zip`, `rpm`, or `wheel`), `member` (the executable path inside an archive or RPM), `tagPrefix` (stripped from GitHub tags such as `azure-cli-2.94.1`), `entry` (the Python module for a wheel), `check` (argv run in the vault after install), and `launcher` (`env` lines and `exec` argv for a tool that is not a standalone binary). `check` argv[0] must be the tool's own name, at most 16 args of at most 256 bytes, with no shell. The manifest may list `runtimes` (`certs`, `libc`, `python`, `shell`, `git`). A GitHub release with no checksum file is allowed only as a pin (`url` and `sha256`). None of the six official catalog tools need that pin: each publishes a checksum, a PyPI digest, or an RPM digest.

`tls: true` is allowed only on `tcp`. `http: true` (either type) says the channel carries plain HTTP/1.1: while the vault is locked or stopped, the Mac side answers `503` with a JSON `message` naming the vault instead of closing with no bytes. `http2: true` (tcp with `tls: true` only) offers HTTP/2 by ALPN (`h2`, then `http/1.1`); the daemon must accept HTTP/2 without TLS by prior knowledge. A client such as kubectl then uses one connection per server instead of one per watch, which matters because a vault holds only about 200 connections from the Mac at once. Each daemon needs at least one asset named `<daemon>-linux-amd64` or `<daemon>-linux-arm64`. An asset of that shape whose daemon is not declared is refused. `plugin.wasm` is required. Other asset names (such as `icon.png`) are allowed. Digests are `sha256:` plus 64 hex digits. The agreed samples use the placeholder `sha256:…` (U+2026); that exact string is accepted so those files validate. Three ASCII dots are not.

A host is a DNS name that contains a dot, `localhost`, or `*.domain` where `domain` itself contains a dot. A bare `*`, a wildcard of one label (`*.com`), a single-label name other than `localhost`, and an IP address are refused. A static rule is `host:port` with the port in `1..65535` and no leading zero. Placeholders may sit in the host, the port, or both.

Export names are relative. A segment that is empty, `.`, or `..`, a leading slash, and a backslash are refused. Several list variables in one template expand as a cartesian product. The same variable used twice takes one value for that row. Expanded names and rules that collide are refused.

`pattern` is a Go regular expression, unanchored unless the author writes `^` and `$`. It is allowed on `text` and `number` only. A variable needs `choices` or `custom: true`.

This package does not marshal a manifest back to YAML. A short-form tool would not round-trip as a string.

## Open issues

- `ExpandStaticRules` cannot fill `{{vault}}`. The install path knows the vault; this signature does not. A rule that uses `{{vault}}` parses and fails at expansion.
- A wildcard of a public suffix such as `*.co.uk` is accepted. Only a single label after `*.` is treated as a whole top-level domain.
- Single-label hosts other than `localhost` are refused, including names that are not public suffixes.
- License is one SPDX identifier. Expressions (`Apache-2.0 OR MIT`) are refused.
- The package does not know which tool names resolve without `from`. That catalog belongs to the resolver.
- A range is not checked for whether any version can satisfy it (`>2 <1` is syntactically fine).
- Daemon CPU types are `amd64` and `arm64` only.
- `pypi:` locators are not parsed beyond "no whitespace". `azl3:` requires a package name matching `[a-z0-9][a-z0-9+._-]*`.
- The sample placeholder digest `sha256:…` is not a checksum. `Parse` accepts it so the agreed sample files validate. An installer has to refuse that placeholder before trusting a release asset.
- Repository identity is the `github.com/owner/repo` string. Pinning GitHub's numeric id is hardening, not this package.
- Two list variables in one name become a cartesian product. No sample does that.
