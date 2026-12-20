package toolsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"strings"
)

const (
	defaultGitHubAPI       = "https://api.github.com"
	defaultAssetPattern    = "{tool}_{version}_linux_{arch}.tar.gz"
	defaultChecksumPattern = "SHA256SUMS"
	maxGitHubPages         = 20
)

// GitHub reads releases of one repository. BaseURL defaults to
// https://api.github.com. AssetPattern and ChecksumPattern select files.
// Patterns substitute {tool}, {name}, {version}, {tag}, {arch}, and {os}
// ("linux"). A pattern that contains *, ?, or [ is matched with path.Match;
// otherwise the expanded string must equal the asset name.
type GitHub struct {
	// BaseURL is the API root. Empty uses https://api.github.com.
	BaseURL string
	// Owner and Repo identify the repository. They are required.
	Owner string
	Repo  string
	// AssetPattern selects the linux binary or archive. Empty uses
	// "{tool}_{version}_linux_{arch}.tar.gz".
	AssetPattern string
	// ChecksumPattern selects the checksums asset. Empty uses "SHA256SUMS".
	ChecksumPattern string
	// TagPrefix is stripped from release tags before version matching.
	// Empty leaves the tag as published, aside from a leading "v".
	TagPrefix string
	// Client is the HTTP client. Nil uses a client with no timeout; cancel
	// through the context.
	Client *http.Client
}

type ghRelease struct {
	TagName    string    `json:"tag_name"`
	Draft      bool      `json:"draft"`
	Prerelease bool      `json:"prerelease"`
	Assets     []ghAsset `json:"assets"`
}

type ghAsset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
	// State is "uploaded" for a finished asset. Empty is treated as uploaded
	// so a minimal fake can omit it.
	State string `json:"state"`
}

// Versions implements [Source]. It returns non-draft release tags with a
// leading "v" and TagPrefix removed. tool must be a non-empty name; it is
// not used to filter tags. A tag that is not a version is skipped.
func (g *GitHub) Versions(ctx context.Context, tool string) ([]string, error) {
	if g == nil {
		return nil, errors.New("toolsrc: nil github source")
	}
	if !validSegment(tool) {
		return nil, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	rels, err := g.releases(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, rel := range rels {
		if rel.Draft {
			continue
		}
		v := g.canonTag(rel.TagName)
		if v == "" {
			continue
		}
		if _, err := parseVersion(v); err != nil {
			continue
		}
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolsrc: github %s/%s: no releases", g.Owner, g.Repo)
	}
	return out, nil
}

// Locate implements [Source]. It downloads the checksums asset and the
// selected file, and refuses a missing or mismatched checksum.
func (g *GitHub) Locate(ctx context.Context, tool, version, arch string) (Artifact, error) {
	if g == nil {
		return Artifact{}, errors.New("toolsrc: nil github source")
	}
	if !validSegment(tool) {
		return Artifact{}, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	if err := checkArch(arch); err != nil {
		return Artifact{}, err
	}
	canon := trimV(version)
	if _, err := parseVersion(canon); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s: %w", tool, err)
	}
	rels, err := g.releases(ctx)
	if err != nil {
		return Artifact{}, err
	}
	var rel *ghRelease
	for i := range rels {
		if rels[i].Draft {
			continue
		}
		if g.canonTag(rels[i].TagName) != canon {
			continue
		}
		if rel != nil {
			return Artifact{}, fmt.Errorf("toolsrc: github %s/%s: more than one release for %s", g.Owner, g.Repo, canon)
		}
		rel = &rels[i]
	}
	if rel == nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s: %s: %w", g.Owner, g.Repo, canon, ErrNotFound)
	}
	assetPat := expandPattern(g.assetPattern(), tool, canon, rel.TagName, arch)
	sumPat := expandPattern(g.sumPattern(), tool, canon, rel.TagName, arch)
	if len(rel.Assets) == 0 && g.publicAPI() {
		a, s := g.synthAssets(tool, canon, rel.TagName, arch)
		rel.Assets = []ghAsset{a, s}
	}
	assets, err := matchAssets(rel.Assets, assetPat)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	if len(assets) == 0 && assetPat != expandPattern(defaultAssetPattern, tool, canon, rel.TagName, arch) {
		assetPat = expandPattern(defaultAssetPattern, tool, canon, rel.TagName, arch)
		assets, err = matchAssets(rel.Assets, assetPat)
		if err != nil {
			return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
		}
	}
	if len(assets) == 0 {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: asset %q: %w", g.Owner, g.Repo, canon, assetPat, ErrNotFound)
	}
	if len(assets) != 1 {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: asset %q matched %d files", g.Owner, g.Repo, canon, assetPat, len(assets))
	}
	sums, err := matchAssets(rel.Assets, sumPat)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	if len(sums) == 0 && sumPat != defaultChecksumPattern {
		sums, err = matchAssets(rel.Assets, defaultChecksumPattern)
		if err != nil {
			return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
		}
	}
	if len(sums) == 0 {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: checksum %q: %w", g.Owner, g.Repo, canon, sumPat, ErrChecksumMissing)
	}
	if len(sums) != 1 {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: checksum %q matched %d files", g.Owner, g.Repo, canon, sumPat, len(sums))
	}
	client := g.http()
	allow := g.allowDownload()
	sumFetched, err := get(ctx, client, sums[0].URL, allow)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, ErrChecksumMissing)
		}
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s checksum: %w", g.Owner, g.Repo, canon, err)
	}
	named, bare, err := parseSumFile(string(sumFetched.body))
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	hash, err := lookupSum(named, bare, assets[0].Name)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	bin, err := get(ctx, client, assets[0].URL, allow)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, ErrNotFound)
		}
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	if assets[0].Size > 0 && int64(len(bin.body)) != assets[0].Size {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: size %d, published %d", g.Owner, g.Repo, canon, len(bin.body), assets[0].Size)
	}
	if err := verifySHA256(bin.body, hash); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: github %s/%s %s: %w", g.Owner, g.Repo, canon, err)
	}
	return Artifact{
		URL:        assets[0].URL,
		SHA256:     hash,
		Size:       int64(len(bin.body)),
		VerifiedBy: "github:" + g.Owner + "/" + g.Repo,
	}, nil
}

func (g *GitHub) canonTag(tag string) string {
	tag = strings.TrimSpace(tag)
	if p := strings.TrimSpace(g.TagPrefix); p != "" {
		tag = strings.TrimPrefix(tag, p)
	}
	return trimV(tag)
}

func (g *GitHub) assetPattern() string {
	if strings.TrimSpace(g.AssetPattern) == "" {
		return defaultAssetPattern
	}
	return g.AssetPattern
}

func (g *GitHub) sumPattern() string {
	if strings.TrimSpace(g.ChecksumPattern) == "" {
		return defaultChecksumPattern
	}
	return g.ChecksumPattern
}

func (g *GitHub) releases(ctx context.Context) ([]ghRelease, error) {
	if !validSegment(g.Owner) || !validSegment(g.Repo) {
		return nil, fmt.Errorf("toolsrc: bad github repository %s/%s", g.Owner, g.Repo)
	}
	base := trimBase(g.BaseURL, defaultGitHubAPI)
	first := base + "/repos/" + url.PathEscape(g.Owner) + "/" + url.PathEscape(g.Repo) + "/releases?per_page=100"
	client := g.http()
	next := first
	seen := map[string]bool{}
	var all []ghRelease
	for page := 0; page < maxGitHubPages && next != ""; page++ {
		if seen[next] {
			return nil, fmt.Errorf("toolsrc: github %s/%s: pagination loop", g.Owner, g.Repo)
		}
		seen[next] = true
		res, err := get(ctx, client, next, nil)
		if err != nil {
			if g.publicAPI() && rateLimited(err) {
				return g.releasesFromAtom(ctx)
			}
			return nil, fmt.Errorf("toolsrc: github %s/%s releases: %w", g.Owner, g.Repo, err)
		}
		var chunk []ghRelease
		if err := json.Unmarshal(res.body, &chunk); err != nil {
			return nil, fmt.Errorf("toolsrc: github %s/%s releases: %w", g.Owner, g.Repo, err)
		}
		all = append(all, chunk...)
		link, err := nextLink(res.header, next)
		if err != nil {
			return nil, fmt.Errorf("toolsrc: github %s/%s: %w", g.Owner, g.Repo, err)
		}
		next = link
	}
	if next != "" {
		return nil, fmt.Errorf("toolsrc: github %s/%s: too many release pages", g.Owner, g.Repo)
	}
	return all, nil
}

func (g *GitHub) http() *http.Client {
	return lockedClient(g.Client, allowHost(hostOf(trimBase(g.BaseURL, defaultGitHubAPI)), g.downloadHosts()...))
}

func (g *GitHub) allowDownload() func(string) bool {
	return allowHost(hostOf(trimBase(g.BaseURL, defaultGitHubAPI)), g.downloadHosts()...)
}

func (g *GitHub) downloadHosts() []string {
	if hostEqual(hostOf(trimBase(g.BaseURL, defaultGitHubAPI)), "api.github.com") {
		return []string{
			"github.com",
			"objects.githubusercontent.com",
			"release-assets.githubusercontent.com",
			"codeload.github.com",
		}
	}
	return nil
}

func nextLink(h http.Header, current string) (string, error) {
	if h == nil {
		return "", nil
	}
	link := h.Get("Link")
	if link == "" {
		return "", nil
	}
	cur, err := url.Parse(current)
	if err != nil {
		return "", fmt.Errorf("toolsrc: current url: %w", err)
	}
	for _, part := range strings.Split(link, ",") {
		part = strings.TrimSpace(part)
		if !strings.Contains(part, "rel=\"next\"") && !strings.Contains(part, "rel=next") {
			continue
		}
		start := strings.IndexByte(part, '<')
		end := strings.IndexByte(part, '>')
		if start < 0 || end < start {
			return "", fmt.Errorf("toolsrc: bad link header %q", h.Get("Link"))
		}
		ref, err := url.Parse(part[start+1 : end])
		if err != nil {
			return "", fmt.Errorf("toolsrc: bad link header: %w", err)
		}
		u := cur.ResolveReference(ref)
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", fmt.Errorf("toolsrc: next link scheme %s refused", u.Scheme)
		}
		if !hostEqual(u.Host, cur.Host) {
			return "", fmt.Errorf("toolsrc: next link host %s refused", u.Host)
		}
		return u.String(), nil
	}
	return "", nil
}

func expandPattern(pattern, tool, version, tag, arch string) string {
	return strings.NewReplacer(
		"{tool}", tool,
		"{name}", tool,
		"{version}", version,
		"{tag}", tag,
		"{arch}", arch,
		"{os}", "linux",
	).Replace(pattern)
}

func matchAssets(assets []ghAsset, pattern string) ([]ghAsset, error) {
	var got []ghAsset
	for _, a := range assets {
		if a.Name == "" || (a.State != "" && a.State != "uploaded") {
			continue
		}
		ok, err := matchPattern(pattern, a.Name)
		if err != nil {
			return nil, err
		}
		if ok {
			got = append(got, a)
		}
	}
	return got, nil
}

func matchPattern(pattern, name string) (bool, error) {
	if strings.ContainsAny(pattern, "*?[") {
		ok, err := path.Match(pattern, name)
		if err != nil {
			return false, fmt.Errorf("toolsrc: pattern %q: %w", pattern, err)
		}
		return ok, nil
	}
	return pattern == name, nil
}
