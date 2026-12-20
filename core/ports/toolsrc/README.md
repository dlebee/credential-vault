# toolsrc

`toolsrc` resolves a plugin tool to one locked file: the newest version inside a range, or an exact pin, plus the URL and SHA-256 of the linux build for a CPU arch.

Resolution runs on the machine that installs or updates a plugin. The vault only receives the locked file. This package does not download pins and does not talk to the vault.

## API

```go
rng, err := toolsrc.ParseRange(">=1.36 <1.40")
ok, err := rng.Match("1.39.2")
best, err := rng.Highest(versions)

var src toolsrc.Source
versions, err = src.Versions(ctx, tool)
art, err = src.Locate(ctx, tool, version, arch) // Artifact{URL, SHA256, Size, VerifiedBy}

locked, err := resolver.Resolve(ctx, toolsrc.ToolSpec{
    Name:  "kubectl",
    Range: ">=1.36 <1.40",
}, "arm64")
// locked is Locked{Name, Version, URL, SHA256, VerifiedBy}
```

`ToolSpec` carries either `Range` or `Pin{Version, URL, SHA256}`, not both. `From` selects a source when the tool is not the built-in name `kubectl`:

| `From` (or `Name` when `From` is empty) | Source |
| --- | --- |
| `kubectl` | dl.k8s.io |
| `github:owner/repo` | GitHub releases |
| `pypi:name` | PyPI JSON API |
| `azl3:package` | Azure Linux 3 RPMs on packages.microsoft.com |

`Resolver` holds the HTTP client, base URLs, the GitHub asset and checksum patterns, how many kubectl minors to walk, and an optional `Verifier`. A zero `Resolver` uses the public base URLs. Per-tool `Asset`, `Checksum`, and `TagPrefix` on `ToolSpec` override the resolver defaults.

`Source` is the list-and-locate surface. `Kubernetes`, `GitHub`, `PyPI`, and `AZL3` implement it. `Compare` orders two versions.

## Ranges

`ParseRange` accepts the forms the manifest uses:

- `>=1.36 <1.40` — comparators `>=`, `>`, `<=`, `<`, `=`, `==`, separated by spaces or commas
- `^2.1` — caret, npm rules (`^2.1` is `>=2.1.0 <3.0.0`, `^0.2.22` is `>=0.2.22 <0.3.0`, `^0.0.3` is `>=0.0.3 <0.0.4`)
- `~1.2` — tilde (`~1.2` is `>=1.2.0 <1.3.0`, `~1.2.3` is `>=1.2.3 <1.3.0`)
- `1.38.x` — trailing `x`, `X`, or `*` (`1.38.x` is `>=1.38.0 <1.39.0`)
- `3.4.1` — exact. A missing component is zero, so `3.4` means `3.4.0` and does not match `3.4.1`

A leading `v` is ignored. Build metadata (`+meta`) is ignored when ordering. A pre-release matches only when the range itself names a pre-release of that same major.minor.patch. `||` is rejected. `Highest` returns the greatest match with one leading `v` removed, keeps the first of two equal versions, and returns `ErrNoMatch` when nothing matches. An unparsable version is an error.

## Sources

Base URLs are roots with no path suffix. Empty means the public site. Redirects stay on that host. `dl.k8s.io` may also redirect to `cdn.dl.k8s.io` and `storage.googleapis.com`. The real GitHub API may download from `github.com` and the `githubusercontent.com` asset hosts. The real PyPI API may download from `files.pythonhosted.org`. Any other host is refused, so a test server cannot send the client at the public internet.

**kubectl.** `Versions` reads `/release/stable.txt`, then `stable-<major>.<minor>.txt` for each minor from that version back through `MinorLookback` (default 32). A 404 skips that minor. Each file contributes its newest patch only. `Locate` downloads `/release/v<version>/bin/linux/<arch>/kubectl` and `kubectl.sha256`. The checksum file may be a bare digest or a `sha256sum` line. The bytes are hashed and must match. `VerifiedBy` is `dl.k8s.io`.

**GitHub.** `Versions` pages through `/repos/{owner}/{repo}/releases` and skips drafts. A tag that is not a semantic version after stripping a leading `v` and `TagPrefix` is skipped; it does not fail the list. When the public API returns 403 (unauthenticated rate limit), `Versions` reads `https://github.com/{owner}/{repo}/releases.atom` and `Locate` synthesizes `https://github.com/{owner}/{repo}/releases/download/{tag}/{asset}` URLs. `Locate` picks one asset and one checksums asset. Patterns substitute `{tool}`, `{name}`, `{version}`, `{tag}`, `{arch}`, and `{os}` (`linux`). `*` `?` `[` use `path.Match`; anything else must equal the asset name. Defaults are `{tool}_{version}_linux_{arch}.tar.gz` and `SHA256SUMS`. If the manifest pattern matches nothing, Locate tries the default pattern so fake tests that still publish the default names keep working. The checksum line for that asset is required. A release with no checksum file is `ErrChecksumMissing`; the only allowed fallback is a manifest pin. `VerifiedBy` is `github:owner/repo`.

**PyPI.** `GET /pypi/{project}/json`. The tool name may differ from the distribution name (`democmd` from `pypi:demo`). A release key that is not a semantic version (PEP 440 pre-releases such as `1.0.0b0`) is skipped. Yanked files are skipped. `Locate` prefers a wheel whose platform tag matches the Go arch (`arm64` → `aarch64`, `amd64` → `x86_64`), then a pure-Python wheel (`any`), then an sdist. `digests.sha256` is required. `VerifiedBy` is `pypi:name`. `ResolveDeps` walks `requires_dist`, skips extras, and picks a hashed wheel for each dependency.

**Azure Linux 3.** `azl3:<package>` reads `repomd.xml` and `primary.xml` from `packages.microsoft.com/azurelinux/3.0/prod` (`base` and `ms-oss`). `arm64` maps to `aarch64`, `amd64` to `x86_64`. Versions are the RPM version field; the newest matching EVR wins by RPM release comparison, not lexicographic sort of the whole EVR. Size and SHA-256 come from primary.xml. `VerifiedBy` is `azl3:package`.

`Locate` checks the hash with `crypto/subtle` and sets `Size` from the body it downloaded. A missing digest is `ErrChecksumMissing`. A mismatch is `ErrChecksumMismatch`. A missing file is `ErrNotFound`.

## Pins and signatures

A pin is checked for a parseable version, an `http` or `https` URL, and a 64-character SHA-256 (an optional `sha256:` prefix is stripped). The file is not downloaded. `VerifiedBy` is `pin`, because the manifest author vouches for those bytes.

`Verifier` is the signature hook.

TODO: no signature scheme is implemented. Kubernetes, GitHub, and PyPI sign releases differently, and that check is still an open hardening item. A nil `Verifier` leaves the checksum source in `VerifiedBy`. A `Verifier` that returns an error fails `Resolve`, which is how a missing signature is refused once a checker exists.

## Decisions

- Checksums are verified inside `Locate` by downloading the file. The caller still has the URL, so a later install step downloads again and should hash again.
- kubectl advertises one patch per minor, the one in `stable-<minor>.txt`. An older patch remains downloadable if `Locate` is given its version, but `Resolve` cannot see it.
- Versions in the lock have no leading `v`. Download paths and GitHub tags keep the upstream spelling.
- `http` pins are allowed so a test can name a local URL. Pins are not fetched here.
- Responses larger than 128 MiB are refused. Callers cancel with the context; the default client has no timeout of its own.
- Bad input returns an error. Nothing in this package panics on a malformed range, version, or response.

## Open issues

- Signature verification is not implemented (`Verifier`).
- Version grammar is semantic versions, not PEP 440. Epochs, local versions, and four numeric components are skipped in a list rather than failing the whole list. A range cannot name those versions.
- Unauthenticated GitHub API is 60 requests per hour. Live tests cache GET bodies under the test's own folder. The atom fallback lists tags but does not carry asset sizes.
- RPM signature verification is not implemented. The digest in primary.xml is checked.
- kubectl's lookback does not cross from major 2 back into major 1. A range older than `MinorLookback` minors behind `stable.txt` will not see those versions.
- `Resolve` does not try the next-lower version when the highest match has no file for the requested arch.
- GitHub asset names are not guessed beyond the configured pattern.
- The bytes `Locate` already hashed are discarded.
