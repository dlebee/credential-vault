# releases

`releases` reads a plugin release and checks it against `SHA256SUMS`.

A plugin is one tag in a GitHub repository. The tag is `v<version>` when the repository holds that plugin alone, and `<path>/v<version>` when several plugins share a repository (the manifest's `path`, such as `plugins/git`). `Latest` chooses the greatest semver with that prefix. It does not call GitHub's single `/releases/latest` URL.

The installer downloads on the Mac. This package does not talk to the vault.

## API

```go
var src releases.Source

rel, err := src.Latest(ctx, releases.Repo{
    Owner: "acme", Name: "credential-vault", Path: "plugins/git",
})
rel, err = src.Get(ctx, repo, "plugins/git/v0.2.0")
body, err := src.Open(ctx, rel.Assets[0])

err = releases.VerifyDir(dir)
err = releases.VerifyFiles(sums, files) // files excludes SHA256SUMS
```

`Release` is `{Tag, RepoID, Immutable, Assets}`. `Asset` is `{Name, Size, URL}`.

| Implementation | Role |
| --- | --- |
| `GitHub` | `GET /repos/{owner}/{repo}` and paginated `GET /repos/{owner}/{repo}/releases`. Downloads `browser_download_url`. |
| `LocalFolder` | One development directory: `cvplugin.yaml`, the other files, and `SHA256SUMS`. |

`GitHub.BaseURL` defaults to `https://api.github.com`. `GitHub.Client` is optional; cancel with the context. `GitHub.ExpectedIDs` maps `"owner/name"` (case-insensitive) to the pinned repository id. `GitHub.MaxAsset` lowers the per-asset cap; zero and any larger value mean `MaxAssetBytes` (256 MiB).

`LocalFolder.RepoID` and `LocalFolder.Immutable` are copied onto the release. Leave them zero and false for a development folder.

`VerifyDir` reads a directory. `VerifyFiles` checks a `SHA256SUMS` document against a map of base name to bytes. Both refuse `PlaceholderDigest` (`sha256:` plus U+2026), the placeholder in the sample manifests.

## Decisions

- Newest means semver precedence, using `toolsrc.Compare`. A pre-release such as `1.3.0-rc.1` is newer than `1.0.0`. GitHub's `prerelease` flag does not drop a tag. Drafts are skipped. Tags that are not `<prefix><semver>` are skipped, including another plugin's tags in the same repository. Two tags that differ only by build metadata are `ErrAmbiguous`, because precedence ignores build metadata.
- The repository id comes from `GET /repos/{owner}/{repo}`, not from the release list. A redirect that stays on the API host is followed, then the id is compared with the pin. The same id after a rename is accepted. A different id is `ErrRepoID`.
- Release pages use `per_page=100` and `Link: rel="next"`. The next URL must stay on the API host. More than 20 pages is an error, so a truncated list is not reported as the newest release. `/releases/latest` is never requested.
- Requests are anonymous, which GitHub limits to 60 an hour per network. When `api.github.com` answers 403 or 429 with no requests left, the same release lookup is repeated through `GitHub.SignedIn`'s routes, if any (the app offers open vaults signed in to GitHub). Only GET, only that host, only the repository and releases paths. The answer passes the same checks. Otherwise the error is a `RateLimitError`, whose text says when to try again.
- Asset downloads follow redirects. Every hop is `https`. When `BaseURL` is `api.github.com`, the download host must be `github.com`, `api.github.com`, `codeload.github.com`, `objects.githubusercontent.com`, or `release-assets.githubusercontent.com`, on port 443. Any other base (a test server) may download from any https host, which is how a fake CDN on a second port works. `http`, userinfo, and a base URL with a path are refused.
- `Open` stops at `MaxAssetBytes` and requires the body length to match `Asset.Size`. It does not hash the file. `VerifyDir` or `VerifyFiles` does that after the files are in hand.
- `SHA256SUMS` is GNU `sha256sum` text mode (`<hex>  <name>`) or binary mode (`<hex> *<name>`). A `sha256:` prefix and upper-case hex are accepted. The file lists every other file in the directory and does not list itself. Checksums are compared with `crypto/subtle`. A comment line is ignored. Symlinks, directories, and names that are not a single asset segment are refused.
- `LocalFolder` parses `cvplugin.yaml` with `spec/manifest` and requires `repository` and `path` to match the requested `Repo`. The tag is the one `CheckTag` accepts. Asset URLs are `file://` URLs of the files inside the directory; `Open` refuses any other path.
- `Immutable` is reported and not enforced. A caller that installs from GitHub can refuse a release whose flag is false.
- Bad input returns an error. Nothing in this package panics on a bad tag, a bad URL, or a bad checksum file.

## Open issues

- Private repositories need a token. This client sends none; `GitHub.SignedIn` is for the rate limit only.
- Release signatures and GitHub artifact attestations are not checked. `SHA256SUMS` shows the bytes match the published list, not who published them.
- A mutable release is returned with `Immutable: false`. Swapping an asset under a tag that was not marked immutable is still possible until the caller refuses that flag.
- A transfer that keeps the numeric id is accepted. The pin detects a different repository at the same name, which is the replacement after a rename or a delete. It does not by itself refuse an owner change that kept the id.
- Tags that merely look like a version (`v1.2`, `nightly`, `plugins/git/latest`) are skipped rather than reported.
- `Verify` does not require the manifest's `assets` map to name the same set of files as `SHA256SUMS`. It does refuse the sample placeholder when that string is a digest in the sums file or appears inside `cvplugin.yaml`.
- GitHub Enterprise download hosts are not on the public allowlist. A non-default `BaseURL` allows any https download host.
- `LocalFolder` does not prove a GitHub id. `RepoID` is whatever the caller stored.
