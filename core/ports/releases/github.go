package releases

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
)

const (
	defaultAPI       = "https://api.github.com"
	maxAPIBytes      = 32 << 20
	maxReleasePages  = 20
	githubAPIVersion = "2022-11-28"
)

// GitHub reads plugin releases from the GitHub releases API.
//
// BaseURL defaults to https://api.github.com and must be https with no path.
// Client is optional; cancel through the context. ExpectedIDs maps "owner/name"
// to the repository id the caller has pinned. Lookup is case-insensitive.
// A repository with no pin is refused. A release whose id differs from the pin
// is refused, which is what a renamed or transferred name points at when a
// different repository now occupies that name.
//
// MaxAsset is the per-asset cap in bytes. Zero uses MaxAssetBytes. A larger
// value is treated as MaxAssetBytes.
type GitHub struct {
	BaseURL     string
	Client      *http.Client
	ExpectedIDs map[string]int64
	MaxAsset    int64
	// SignedIn, when set, returns routes that add a GitHub sign-in to a
	// request; this package never sees the token. They are used only after
	// api.github.com says the anonymous allowance is used up, to repeat
	// that release lookup (GET), in order until one answers. Asset
	// downloads never use them, and every check stays the same.
	SignedIn func() []http.RoundTripper
}

var _ Source = (*GitHub)(nil)

// Latest implements Source. Drafts are skipped. Tags that are not
// v<semver> or <path>/v<semver> are skipped. The greatest remaining semver wins.
// GitHub's prerelease flag is not a filter: a tag v1.2.3 marked prerelease is
// still semver 1.2.3, and a tag v2.0.0-rc.1 is newer than v1.9.0.
func (g *GitHub) Latest(ctx context.Context, repo Repo) (Release, error) {
	id, rels, err := g.list(ctx, repo)
	if err != nil {
		return Release{}, err
	}
	cands, err := collect(repo, rels)
	if err != nil {
		return Release{}, err
	}
	best, err := selectLatest(cands)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Release{}, fmt.Errorf("releases: %s: %w", repo.label(), err)
		}
		return Release{}, err
	}
	return toRelease(id, best.rel)
}

// Get implements Source. tag must use repo's prefix. A draft is ErrNotFound.
func (g *GitHub) Get(ctx context.Context, repo Repo, tag string) (Release, error) {
	id, rels, err := g.list(ctx, repo)
	if err != nil {
		return Release{}, err
	}
	if _, ok := matchTag(tagPrefix(repo), tag); !ok {
		return Release{}, fmt.Errorf("releases: tag %q does not match %s<version>", tag, tagPrefix(repo))
	}
	var found *ghRelease
	for i := range rels {
		if rels[i].Draft || rels[i].TagName != tag {
			continue
		}
		if found != nil {
			return Release{}, fmt.Errorf("releases: duplicate tag %s", tag)
		}
		found = &rels[i]
	}
	if found == nil {
		return Release{}, fmt.Errorf("releases: %s: %w", tag, ErrNotFound)
	}
	return toRelease(id, *found)
}

// Open implements Source. It downloads asset.URL, follows redirects, and
// requires https on every hop. The body is limited to the asset cap and, when
// Asset.Size is set, to that size. The caller closes the body.
// Open does not check SHA256SUMS; call Verify on the files after they are read.
func (g *GitHub) Open(ctx context.Context, asset Asset) (io.ReadCloser, error) {
	if err := ctxCheck(ctx); err != nil {
		return nil, err
	}
	if g == nil {
		return nil, fmt.Errorf("releases: nil github source")
	}
	if err := validFileName(asset.Name); err != nil {
		return nil, err
	}
	if asset.Size < 0 {
		return nil, fmt.Errorf("releases: %s: negative size", asset.Name)
	}
	max := g.maxAsset()
	if asset.Size > max {
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, ErrTooLarge)
	}
	base, err := g.root()
	if err != nil {
		return nil, err
	}
	body, _, err := g.getStream(ctx, base, asset.URL, max, asset.Size, true)
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, err)
	}
	return body, nil
}

func (g *GitHub) maxAsset() int64 {
	if g == nil || g.MaxAsset <= 0 || g.MaxAsset > MaxAssetBytes {
		return MaxAssetBytes
	}
	return g.MaxAsset
}

func (g *GitHub) list(ctx context.Context, repo Repo) (int64, []ghRelease, error) {
	if err := ctxCheck(ctx); err != nil {
		return 0, nil, err
	}
	if g == nil {
		return 0, nil, fmt.Errorf("releases: nil github source")
	}
	if err := validateRepo(repo); err != nil {
		return 0, nil, err
	}
	want, err := g.expectedID(repo)
	if err != nil {
		return 0, nil, err
	}
	base, err := g.root()
	if err != nil {
		return 0, nil, err
	}
	var doc ghRepo
	if err := g.getJSON(ctx, base, repoAPI(base, repo, ""), &doc); err != nil {
		return 0, nil, fmt.Errorf("releases: %s: %w", repo.label(), err)
	}
	if doc.ID <= 0 {
		return 0, nil, fmt.Errorf("releases: %s: repository id missing", repo.label())
	}
	if doc.ID != want {
		return 0, nil, fmt.Errorf("releases: %s: %w: got %d (%s) want %d", repo.label(), ErrRepoID, doc.ID, doc.FullName, want)
	}
	rels, err := g.allReleases(ctx, base, repo)
	if err != nil {
		return 0, nil, fmt.Errorf("releases: %s: %w", repo.label(), err)
	}
	return doc.ID, rels, nil
}

func (g *GitHub) expectedID(repo Repo) (int64, error) {
	wantKey := repo.Owner + "/" + repo.Name
	var (
		id    int64
		found int
	)
	for k, v := range g.ExpectedIDs {
		if strings.EqualFold(strings.TrimSpace(k), wantKey) {
			id = v
			found++
		}
	}
	if found == 0 {
		return 0, fmt.Errorf("releases: %s: repository id is not pinned", repo.label())
	}
	if found > 1 {
		return 0, fmt.Errorf("releases: %s: ambiguous repository id pin", repo.label())
	}
	if id <= 0 {
		return 0, fmt.Errorf("releases: %s: pinned repository id %d is invalid", repo.label(), id)
	}
	return id, nil
}

func (g *GitHub) allReleases(ctx context.Context, base *url.URL, repo Repo) ([]ghRelease, error) {
	next := repoAPI(base, repo, "/releases")
	seen := map[string]bool{}
	var all []ghRelease
	for page := 0; page < maxReleasePages && next != ""; page++ {
		if seen[next] {
			return nil, fmt.Errorf("releases: pagination loop")
		}
		seen[next] = true
		body, hdr, err := g.getBytes(ctx, base, next, maxAPIBytes, false)
		if err != nil {
			return nil, err
		}
		var chunk []ghRelease
		if err := json.Unmarshal(body, &chunk); err != nil {
			return nil, fmt.Errorf("releases: %s: %w", next, err)
		}
		all = append(all, chunk...)
		link, err := nextLink(hdr, next)
		if err != nil {
			return nil, err
		}
		next = link
	}
	if next != "" {
		return nil, fmt.Errorf("releases: too many release pages")
	}
	return all, nil
}

type ghRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

type ghRelease struct {
	TagName    string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Immutable  bool      `json:"immutable"`
	Assets     []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	State              string `json:"state"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func toRelease(id int64, rel ghRelease) (Release, error) {
	out := Release{
		Tag:       rel.TagName,
		RepoID:    id,
		Immutable: rel.Immutable,
		Assets:    []Asset{},
	}
	seen := map[string]bool{}
	for _, a := range rel.Assets {
		if a.State != "" && a.State != "uploaded" {
			continue
		}
		if err := validFileName(a.Name); err != nil {
			return Release{}, fmt.Errorf("releases: %s: %w", rel.TagName, err)
		}
		if seen[a.Name] {
			return Release{}, fmt.Errorf("releases: %s: duplicate asset %s", rel.TagName, a.Name)
		}
		seen[a.Name] = true
		if a.Size < 0 {
			return Release{}, fmt.Errorf("releases: %s: asset %s: negative size", rel.TagName, a.Name)
		}
		if strings.TrimSpace(a.BrowserDownloadURL) == "" {
			return Release{}, fmt.Errorf("releases: %s: asset %s: missing download url", rel.TagName, a.Name)
		}
		out.Assets = append(out.Assets, Asset{
			Name: a.Name,
			Size: a.Size,
			URL:  a.BrowserDownloadURL,
		})
	}
	return out, nil
}

func (g *GitHub) root() (*url.URL, error) {
	raw := strings.TrimSpace(g.BaseURL)
	if raw == "" {
		raw = defaultAPI
	}
	raw = strings.TrimRight(raw, "/")
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("releases: base url: %w", err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("releases: base url %q: %w", raw, ErrScheme)
	}
	if strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("releases: base url %q must be a scheme and host", raw)
	}
	return u, nil
}

func repoAPI(base *url.URL, repo Repo, suffix string) string {
	u := *base
	u.Path = "/repos/" + url.PathEscape(repo.Owner) + "/" + url.PathEscape(repo.Name) + suffix
	u.RawQuery = ""
	u.Fragment = ""
	if suffix == "/releases" {
		u.RawQuery = "per_page=100"
	}
	return u.String()
}
