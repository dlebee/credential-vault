# resolver

`resolver` turns a plugin manifest's tools into a lock of exact files. A tool is a version range (`>=1.36 <1.40`, `^2.1`, `~1.2`) or an exact pin (`version`, `url`, `sha256`). Resolution runs on the Mac, on Install or Update, and the lock is what the vault installs. This package does not push files into the vault and does not talk to Touch ID.

Ranges and pins are resolved with `core/ports/toolsrc`. Tests point that client at `core/fakes/toolsrc` (`-tags fakes`) so nothing dials the public internet.

## API

```go
lock, err := resolver.Resolve(ctx, manifest, "arm64", resolver.Options{
    IncludeOptional: map[string]bool{"kubelogin": true},
    Sources:         &toolsrc.Resolver{KubeBase: kube.URL},
})
// lock is Lock{Plugin, Version, Arch, Tools []Locked}

err = resolver.Save(path, lock)
lock, err = resolver.Load(path)

delta, err := resolver.Diff(old, lock)
if delta.AsksForNewTools() {
    // the update adds a tool the previous lock did not have; wait for the user
}

shared, err := resolver.MergeVault([]resolver.Lock{kubernetes, azure})
err = resolver.Fetch(ctx, shared.Tools[0].Locked(), dst)
```

`Options.Sources` nil uses the public dl.k8s.io, GitHub, and PyPI endpoints. `IncludeOptional` nil locks no optional tools. A true value locks that optional tool. A false value leaves it out. A key that is not an optional tool on the manifest is an error.

`Locked` carries the tool name, exact version, URL, lowercase SHA-256, byte size when a range was downloaded while resolving, `VerifiedBy` (`dl.k8s.io`, `github:owner/repo`, `pypi:name`, `azl3:package`, or `pin`), and the manifest constraint in `Range`. A pin's range is its exact version. `Optional` is true when the tool was optional and the caller asked for it. `Kind`, `Member`, and `Entry` tell the vault how to unpack the file. `Files` are extra hashed wheels a PyPI tool needs.

`Resolve` refuses a tool whose source publishes no checksum, or whose published checksum does not match the file (`toolsrc.ErrChecksumMissing`, `toolsrc.ErrChecksumMismatch`). A pin must have both a URL and a SHA-256. `Sources.Verifier`, when set, is the signature hook toolsrc already calls; a nil verifier leaves the checksum source in `VerifiedBy`.

`Save` writes indented JSON, tools sorted by name, `&` left as `&`. The file mode is `0600`. The bytes are written to a temporary sibling and renamed into place. `Load` returns tools sorted by name, digests in lowercase with no `sha256:` prefix, and rejects unknown fields, a second JSON value, a duplicate tool name, and a file larger than 1 MiB.

`Diff` compares tools by name. `Added`, `Removed`, and `Changed` are sorted by name and are never nil. A tool is unchanged when version, URL, SHA-256, size, verifier, range, and optional flag all match. `AsksForNewTools` is true when `Added` is non-empty: an update that asks for tools the previous lock did not have. A newer build of a tool that was already locked is `Changed`. Plugin id, plugin version, and arch are not part of the delta.

`MergeVault` picks one file per tool name for a vault. The chosen version is the highest locked version that satisfies every plugin's range. A plugin that locked a different version still accepts the chosen one when that version sits inside its range. The same version stored as two different digests, or two non-zero lengths, is `*ConflictError` with `Reason` `ConflictFile`. No version that satisfies every range is `ConflictRange`. The error text names each plugin, its range, and the version it locked. Locks must share one arch. The same plugin id twice is an error. An empty list is an empty vault.

`VaultTool.URL` comes from the lexicographically first plugin that locked the chosen version. When those bytes were also checked by an upstream checksum, `VerifiedBy` names that source rather than `pin`. `NeededBy` lists every plugin that asked, with the constraint it declared. `Optional` is true only when every one of them marked the tool optional.

`Fetch` streams the URL to a temporary file in the destination's directory, then checks length and SHA-256. The temporary file is renamed onto the destination only when both checks pass. A failure leaves the destination as it was and removes the temporary file. A non-zero `Locked.Size` must match the body. A declared `Content-Length` must match the body when the response was not decompressed. The digest is compared in constant time and a mismatch is `toolsrc.ErrChecksumMismatch`. A length mismatch is `ErrSize`. An empty digest or an empty `VerifiedBy` is refused before the request (`toolsrc.ErrChecksumMissing`). Redirects stay on `http` and `https` and stop after ten hops. Cancel with the context; the client has no deadline of its own. Bodies larger than `MaxDownloadBytes` (128 MiB) are refused.

## Decisions

- The lock remembers the manifest constraint (`Range`) so `MergeVault` can run later without the manifest. A pin is an exact constraint: `3.4.1` matches `3.4.1` and nothing else.
- Optional tools stay out of the lock until something passes them in `IncludeOptional`. `suggest` and `description` stay on the manifest; they change the tab's hint and never install a tool.
- `Arch` is part of the lock. A vault is one CPU, and merging an arm64 lock with an amd64 lock is refused.
- Checksums are checked twice. toolsrc downloads a ranged file while locating it, and `Fetch` downloads it again on the Mac (lab e14) before anything is pushed into the vault. The size recorded on a range is the length of that first download.
- A pin is not downloaded by `Resolve`. Its `Size` is zero, which means "length not recorded". `Fetch` still checks the hash, and the `Content-Length` when the server sends one.
- The URL of a shared tool is taken from the first plugin id that locked the chosen version. The same digest is the same file, so a second URL is not a conflict.
- `Diff` is per plugin lock. Sharing across plugins is `MergeVault`. The installer diffs the plugin's old and new locks, and merges the vault's locks, as two steps.
- JSON object keys follow the struct field order. Re-saving a loaded lock produces the same bytes.
- Bad input returns an error. Nothing in this package panics on a bad manifest, lock file, or download.

## Open issues

- `MergeVault` does not ask upstream for a version in the intersection of the ranges. It only chooses among versions already locked. If those versions miss the intersection, the result is a conflict even when some other release would fit every range. The installer can resolve each plugin again and merge once more.
- Signature verification is still toolsrc's `Verifier`. Nothing in that package checks a signature yet. A checksum proves the download matches what the source published.
- `Diff` compares version, URL, SHA-256, size, verifier, range, and optional flag. A change that only touches `Kind` or `Member` is not reported as `Changed`.
- `Fetch` follows redirects to any `http` or `https` host. The locked URL is already the one the manifest or the source named. Host allow-lists for a vault download were a vault-side rule in lab e14; this download happens on the Mac.
- A pin larger than 128 MiB is refused. The same cap applies to files toolsrc downloads while resolving.
- An empty ranged file is stored with `Size` zero, the same value a pin uses for "length not recorded". The hash is still checked.
- A directory sync error is returned after the checked bytes have been renamed into place. The file is the locked file; the installer can fetch it again.
- A crash during `Fetch` or `Save` can leave a `.fetch-*` or `.lock-*` file next to the destination.
- Version grammar is toolsrc's semantic versions, not PEP 440. List entries that are not semantic versions are skipped by the source.
- `Resolve` does not re-run `manifest.Parse`. The caller passes a manifest it has already parsed. Pin URLs may be `http` so a test can name a local server; `Parse` itself requires `https`.

## Live resolve (2026-12-20)

`go test -tags live -count=1 ./core/resolver -run TestLiveOfficialTools` resolved and downloaded every official catalog tool for arm64 and amd64 from the public sites. No official tool needed a manifest-pinned sha256.

| Arch | Tool | Version | SHA-256 |
| --- | --- | --- | --- |
| arm64 | kubectl | 1.38.0 | `221b7e17e75568a6b65f8c73e8c2db5392784c0083328b83e9c80e603817eee0` |
| arm64 | az | 2.94.1 | `b9f1f6551d193b437d5f23b913dab062274a45246ce82c18d4b971842e8be2a0` |
| arm64 | kubelogin | 0.2.23 | `b3c0bcf4b6aa87a6347dafb95049c8a28ca133ff0d2dbb384439511dbc151319` |
| arm64 | gh | 2.108.0 | `46bb1b078dc84ce817b6a14dc1eeb3e1d7c7e6c16f61a84b73ed8a2f4466df02` |
| arm64 | git | 2.45.4 | `01605972dc9698789fb628ee10b08c39447e334d5a6b438d2f9ec929b3a63b0a` |
| arm64 | doctl | 2.19.0 | `5c3ed193c8ad4ac85f6e80de1b756511183ea6e0a7f8af66dbfc1465c911c162` |
| arm64 | linode-cli | 5.72.0 | `ee05fbbf0cfcdb0115d1500e15438c3dab813742871c477e8d7709d83eff2d3e` |
| amd64 | kubectl | 1.38.0 | `1926169e7cc6b4db41157ea544fb523ef2bf610602d2685839e5628fea9c6cdd` |
| amd64 | az | 2.94.1 | `b24a83b1e93ff594e51304d8e342f25f0e84a9be73b7a635f05ace2c234d649a` |
| amd64 | kubelogin | 0.2.23 | `d4c6f4f6aef1bbbc187c4ce818946e8b2f0624cdf58b80f7e0beaceeb51c6c9e` |
| amd64 | gh | 2.108.0 | `09e70fd99387e52be0194131aafbac111d3404970ccc0a936f77654bba5f691e` |
| amd64 | git | 2.45.4 | `f70980a148b4e0661ec659fb39a6d96c3998c4e8c2ad857305f1b626acad7024` |
| amd64 | doctl | 2.19.0 | `97ec784d7e47b9d773af695b8880128bdc8e799de70084ab1c9a111932b521bc` |
| amd64 | linode-cli | 5.72.0 | `ee05fbbf0cfcdb0115d1500e15438c3dab813742871c477e8d7709d83eff2d3e` |

GET bodies are cached in `livecache/` (gitignored).
