# releases fake

An httptest GitHub releases API for `core/ports/releases`. It listens on two TLS hosts: the API, and a second host that asset downloads can redirect to. Tests point `GitHub.BaseURL` at `Server.URL()` and `GitHub.Client` at `Server.Client()`. Nothing here dials the public internet.

Every file that serves the API is built only with `-tags fakes`. Without that tag the package is an empty stub, so `go test ./...` still compiles.

```bash
go test -race -count=1 -tags fakes ./core/fakes/releases/...
```

## API

```go
srv, err := releases.New(releases.Config{
    PageSize: 2,
    Repos: []releases.RepoConfig{{
        Owner: "acme", Name: "widgets", ID: 42,
        Aliases: []releases.Alias{{Owner: "old", Name: "widgets"}},
        Releases: []releases.ReleaseConfig{{
            Tag: "plugins/git/v0.3.0", Immutable: true,
            Assets: []releases.AssetConfig{{
                Name: "plugin.wasm", Body: []byte("wasm"), Redirect: true,
            }},
        }},
    }},
})
defer srv.Close()

src := &port.GitHub{
    BaseURL: srv.URL(), Client: srv.Client(),
    ExpectedIDs: map[string]int64{"acme/widgets": 42, "old/widgets": 42},
}
```

`New` returns an error on an empty catalog, a bad name, a non-positive id, or a duplicate repository, id, alias, tag, or asset. It does not panic.

`URL` is the API root. `CDNURL` is the second host. `Client` trusts both certificates and speaks HTTP/1.1. `Seen` counts recorded requests whose host and request URI contain a substring. `Close` stops both hosts.

`GET /repos/{owner}/{name}` returns `id`, `name`, and `full_name`. An alias answers `301` to the canonical repository, whose id is unchanged. `GET /repos/{owner}/{name}/releases` returns the configured order, not semver order, with `draft`, `prerelease`, `immutable`, and assets. `GET .../releases/latest` is `404`. Downloads are `GET .../releases/download/{tag}/{file}`; a tag may contain slashes, and the file name is the last segment.

## What a test can publish

| Field | Effect |
| --- | --- |
| `PageSize` | Splits the list and sends `Link: rel="next"`. Zero is one page. The client's `per_page` is ignored. |
| `RepoConfig.ID` | The numeric id. A second repo at a name the caller pinned to a different id is the renamed-repository case. |
| `Alias` | The old name redirects here and keeps this id. |
| `ReleaseConfig.Draft` | Listed with `draft: true`. |
| `ReleaseConfig.Immutable` | The `immutable` field. |
| `AssetConfig.Sum` | Digest written into `SHA256SUMS`. Empty means the SHA-256 of `Body`. Another token is a tampered file. `PlaceholderDigest` is written through. |
| `AssetConfig.OmitFromSums` | The file is an asset and is absent from `SHA256SUMS`. |
| `AssetConfig.State` | Empty or `uploaded` is downloadable. Any other state is listed and returns 404 on download. |
| `AssetConfig.Redirect` | The API download responds `302` to the same path on the second host. |
| `AssetConfig.Location` | The download responds `302` to this exact URL. |
| `AssetConfig.Loop` | The download redirects to itself. |
| `AssetConfig.DownloadURL` | `browser_download_url` is this URL, so the client does not use the download path. |
| `ReleaseConfig.NoSums` | `SHA256SUMS` is not generated. An asset of that name is kept as given. |

`SHA256SUMS` is appended unless the release already contains that file or `NoSums` is set. Its lines are `<hex>  <name>`, the form the port accepts.

## Decisions

- The catalog is built before either server starts. Handlers only read it. `Seen` takes a mutex.
- Download URLs point at this API. A redirect to the second host is opt-in per asset, because the real client allows another https host only when the base is not `api.github.com`.
- Constructors copy asset bytes, so the caller can reuse the slice.
- `/releases/latest` is a 404 on purpose. A client that uses it fails, which matches the port refusing that shortcut.

## Open issues

- There is no auth, rate-limit, or draft-visibility distinction. Every configured release is listed to anyone who can reach the server.
- Pagination ignores the client's `per_page` and uses `Config.PageSize`.
- The second host serves the same routes as the API. Only asset downloads are meant to land there.
