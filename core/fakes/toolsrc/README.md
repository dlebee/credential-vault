# toolsrc fakes

httptest servers that imitate the three tool sites `core/ports/toolsrc` knows how to read. They exist so resolver tests never dial the public internet. Every file in this package is built only with `-tags fakes`.

## API

```go
kube, err := toolsrc.NewKubernetes([]toolsrc.KubeBinary{{
    Version: "1.39.8",
    Arch:    "arm64",
    Body:    []byte("kubectl"),
}})

gh, err := toolsrc.NewGitHub(toolsrc.GitHubConfig{
    Owner: "acme", Repo: "mytool",
    Releases: []toolsrc.GitRelease{{
        Tag: "v2.4.3",
        Assets: []toolsrc.GitAsset{{
            Name: "mytool_2.4.3_linux_arm64.tar.gz",
            Body: []byte("archive"),
        }},
    }},
})

py, err := toolsrc.NewPyPI("demo", []toolsrc.PyDist{{
    Version: "1.2.5",
    Filename: "demo-1.2.5-py3-none-any.whl",
    Body: []byte("wheel"),
}})
```

Point a `ports/toolsrc.Resolver` at `srv.URL` (`KubeBase`, `GitHubAPI`, or `PyPIBase`) and resolve as usual.

`NewKubernetes` serves `stable.txt`, `stable-<minor>.txt`, and `/release/v<version>/bin/linux/<arch>/kubectl` with `kubectl.sha256`. `stable.txt` is the highest version. Each minor file is the highest patch of that minor. A minor that was not configured returns 404.

`NewGitHub` serves `GET /repos/{owner}/{repo}/releases` and `.../releases/download/{tag}/{name}`. `PageSize` above zero splits the list and sends `Link: rel="next"`. `Draft` is reported as `draft: true`.

`NewPyPI` serves `GET /pypi/{project}/json` and `/packages/{filename}`.

## Bad checksums

| Field | Effect |
| --- | --- |
| `KubeBinary.Sum`, `GitAsset.Sum`, `PyDist.Sum` | Digest published upstream. Empty means the SHA-256 of `Body`. A different digest is a wrong checksum. |
| `KubeBinary.MissingSum`, `GitRelease.NoSums`, `PyDist.NoDigest` | The checksum is absent (404, no checksums asset, or no `digests.sha256`). |
| `GitAsset.OmitSum` | The checksums file exists but has no line for that asset. |
| `KubeBinary.BareSum` | The `.sha256` file is a bare digest. Otherwise it is a `sha256sum` line. |
| `PyDist.Yanked` | The file is yanked. A version whose files are all yanked disappears from the JSON version set the client keeps. |

## Decisions

- Catalogues are built before the server starts and handlers only read them.
- Download URLs point back at the same server, which is the only host the real client allows for a non-public base URL.
- Constructors return an error on a duplicate file, an empty catalogue, or a version the port cannot parse. They do not panic.
- The fake imports the port's `Compare` so `stable.txt` picks the same highest version the resolver will.

## Open issues

- There is no fake signature and no test key. `Verifier` is still unimplemented in the port; tests pass a stub when they need the hook to fail or to set `VerifiedBy`.
- There is no Azure Linux RPM server. That source is not in the port yet.
- GitHub pagination ignores the client's `per_page` and uses `GitHubConfig.PageSize` instead, so a test can force a second page without publishing a hundred releases.
