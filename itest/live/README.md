# live

Real-site tests for the official catalog tools. No VM. No fakes. The
resolver talks to the public sites the manifests name: `dl.k8s.io`,
`api.github.com`, GitHub asset hosts, `pypi.org`, `files.pythonhosted.org`,
and `packages.microsoft.com`.

```
make live-test
```

That is `go test -tags live -count=1 -timeout 45m ./itest/live/...`.
The target is opt-in and is never part of `make test`.

A first run downloads every tool for arm64 and amd64 and the runtime
RPMs those plugins ask for. Expect about 15–25 minutes on a cold cache,
and a few minutes when `cache/` is warm. The cache is gitignored and
lives under this directory, keyed by URL and by SHA-256. It is never
written to the home directory.

## What a subtest does

`TestCatalogChecks` reads `plugins/<id>/cvplugin.yaml` (no hard-coded
tool versions) and requires every official tool to carry the contract
`check:` argv. A plugin with no `runtimes:` is logged, not failed.

`TestLiveTools/<plugin>/<tool>/<arch>`:

1. Parse the plugin manifest.
2. Resolve every tool, including optional ones such as kubelogin, with
   `core/resolver` and `core/ports/toolsrc` against the real sites.
3. Download the locked file (`resolver.Fetch`, or the SHA-256 cache)
   and any extra hashed wheels on the lock.
4. Check SHA-256 and size.
5. Unpack with the declared `kind` (`binary`, `tar.gz`, `zip`, `rpm`,
   or `wheel`).
6. Require the manifest `member` after expanding `{version}` and
   `{arch}`. Guessing a path happens only when `member` is absent.
   A wheel has no executable member: the test requires
   `<entry>/__init__.py` or `<entry>/__main__.py` and that the plugin
   lists the `python` runtime. Native tools (`kubectl`, `gh`, `doctl`,
   `kubelogin`) must be a 64-bit ELF for that arch. A `#!` script is
   accepted only when the tool has a launcher or the plugin lists the
   `python` or `shell` runtime.

`TestLiveRuntimes/<plugin>/runtime/<layer>/<arch>` reads
`core/engine/runtimes.json`, downloads every pinned RPM of that layer
and of its `deps` into the same root, checks SHA-256 and size, unpacks
the payload, and requires an ELF for that arch except on data-only
layers (`certs`, `tzdata`). A plugin that lists no runtimes has nothing
to test here.

## Decisions

- Optional tools are resolved. kubelogin is part of the Azure CLI
  plugin even though Install leaves it out until the tab adds it.
- Unpack lives in this package so the live tier can inspect the member
  without a VM. It follows the old guest (`src/guest/agent` unpack,
  `src/guest/rpmx`): same kinds, same usr-merge aliases, no scriptlets.
- The runtime catalog is `core/engine/runtimes.json`: a JSON array of
  layers whose `packages` object is keyed by `arm64` and `amd64`. Each
  layer's `deps` are unpacked into the same root first, so `python` and
  `git` are checked with `libc` present.
- `kind`, `member`, `entry`, `check`, and `launcher` are read from
  `spec/manifest`. The lock copies the same fields after placeholder
  expansion.
- GitHub API pages and download bodies are cached under `cache/http`.
  Unauthenticated `api.github.com` allows 60 requests an hour; a cold
  resolve of cli/cli, digitalocean/doctl, Azure/kubelogin, Azure/azure-cli
  and git/git needs more than one page each. Failed responses are not
  cached. A 403 whose remaining quota is 0 waits until the reset (at most
  15 minutes) and retries once, still with no token.
- `resolver.Fetch` is skipped on a rerun when `cache/sha256/<digest>`
  already holds the locked bytes. The digest and size are still checked.

## Open issues

- amd64 artifacts are downloaded and inspected on this arm64 Mac. They
  are not executed here.
- Signature verification is still the resolver's open item. These tests
  check the published checksum only.
- A wheel's extra dependency files are checksummed. The live tier does
  not build a venv or run the module; that is the VM tier's check.
