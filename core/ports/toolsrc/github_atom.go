package toolsrc

import (
	"context"
	"fmt"
	"regexp"
	"strings"
)

var atomTagRE = regexp.MustCompile(`/releases/tag/([^"'<\s]+)`)

func (g *GitHub) publicAPI() bool {
	return hostEqual(hostOf(trimBase(g.BaseURL, defaultGitHubAPI)), "api.github.com")
}

func (g *GitHub) releasesFromAtom(ctx context.Context) ([]ghRelease, error) {
	u := "https://github.com/" + g.Owner + "/" + g.Repo + "/releases.atom"
	res, err := get(ctx, g.http(), u, g.allowDownload())
	if err != nil {
		return nil, fmt.Errorf("toolsrc: github %s/%s atom: %w", g.Owner, g.Repo, err)
	}
	seen := map[string]bool{}
	var out []ghRelease
	for _, m := range atomTagRE.FindAllStringSubmatch(string(res.body), -1) {
		tag := m[1]
		if seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, ghRelease{TagName: tag})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolsrc: github %s/%s atom: no releases", g.Owner, g.Repo)
	}
	return out, nil
}

func (g *GitHub) synthAssets(tool, version, tag, arch string) (asset, sum ghAsset) {
	assetName := expandPattern(g.assetPattern(), tool, version, tag, arch)
	sumName := expandPattern(g.sumPattern(), tool, version, tag, arch)
	base := "https://github.com/" + g.Owner + "/" + g.Repo + "/releases/download/" + tag + "/"
	return ghAsset{Name: assetName, URL: base + assetName, State: "uploaded"},
		ghAsset{Name: sumName, URL: base + sumName, State: "uploaded"}
}

func rateLimited(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "status 403") || strings.Contains(s, "rate limit")
}
