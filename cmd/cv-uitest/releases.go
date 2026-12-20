//go:build fakes

package main

import (
	"fmt"
	"os"
	"path/filepath"

	fakereleases "github.com/dlebee/credential-vault/core/fakes/releases"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/spec/manifest"
)

const pluginRepoID int64 = 42

func startPluginReleases(set *pluginSet) (*fakereleases.Server, *releases.GitHub, error) {
	var rels []fakereleases.ReleaseConfig
	for _, id := range pluginIDs {
		p := set.Plugins[id]
		entries, err := os.ReadDir(p.Dist)
		if err != nil {
			return nil, nil, fmt.Errorf("cv-uitest: read dist %s: %w", id, err)
		}
		raw, err := os.ReadFile(filepath.Join(p.Dist, "cvplugin.yaml"))
		if err != nil {
			return nil, nil, fmt.Errorf("cv-uitest: manifest %s: %w", id, err)
		}
		m, err := manifest.Parse(raw)
		if err != nil {
			return nil, nil, fmt.Errorf("cv-uitest: parse %s: %w", id, err)
		}
		var assets []fakereleases.AssetConfig
		for _, e := range entries {
			if e.IsDir() || e.Name() == "SHA256SUMS" {
				continue
			}
			body, err := os.ReadFile(filepath.Join(p.Dist, e.Name()))
			if err != nil {
				return nil, nil, err
			}
			assets = append(assets, fakereleases.AssetConfig{Name: e.Name(), Body: body})
		}
		tag := m.Path + "/v" + m.Version
		if m.Path == "" {
			tag = "v" + m.Version
		}
		rels = append(rels, fakereleases.ReleaseConfig{
			Tag:       tag,
			Immutable: true,
			Assets:    assets,
		})
	}
	srv, err := fakereleases.New(fakereleases.Config{
		Repos: []fakereleases.RepoConfig{{
			Owner:    "dlebee",
			Name:     "credential-vault",
			ID:       pluginRepoID,
			Releases: rels,
		}},
	})
	if err != nil {
		return nil, nil, fmt.Errorf("cv-uitest: fake releases: %w", err)
	}
	src := &releases.GitHub{
		BaseURL:     srv.URL(),
		Client:      srv.Client(),
		ExpectedIDs: map[string]int64{"dlebee/credential-vault": pluginRepoID},
	}
	return srv, src, nil
}
