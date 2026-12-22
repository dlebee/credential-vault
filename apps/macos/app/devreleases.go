package main

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

// officialRepo is where the catalog's official plugins are published.
const (
	officialOwner = "dlebee"
	officialName  = "credential-vault"
	// officialRepoID is GitHub's id for dlebee/credential-vault. Release
	// lookups refuse a repository whose id is not pinned, so a renamed or
	// re-created repository under the same name is never trusted.
	officialRepoID int64 = 1501389013
)

var devPluginID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// devReleases serves the official plugins from release folders built from
// this checkout and bundled at Resources/dev-plugins/<id>. Only a dev
// build (appVersion "dev") uses it: nothing is published while the
// rewrite is unreleased. Any other repository goes to next.
type devReleases struct {
	dir  string
	next releases.Source
}

var _ releases.Source = devReleases{}

// officialGitHub reads releases from GitHub with the official repository's
// id pinned. signedIn may be nil (releases.GitHub.SignedIn).
func officialGitHub(signedIn func() []http.RoundTripper) *releases.GitHub {
	return &releases.GitHub{ExpectedIDs: map[string]int64{officialOwner + "/" + officialName: officialRepoID}, SignedIn: signedIn}
}

// pluginSource returns the release source for this build.
func pluginSource(lay BundleLayout, signedIn func() []http.RoundTripper) releases.Source {
	gh := officialGitHub(signedIn)
	if appVersion != "dev" || lay.Resources == "" {
		return gh
	}
	dir := filepath.Join(lay.Resources, "dev-plugins")
	if st, err := os.Stat(dir); err != nil || !st.IsDir() {
		return gh
	}
	return devReleases{dir: dir, next: gh}
}

func (d devReleases) folder(repo releases.Repo) (*releases.LocalFolder, bool) {
	if !strings.EqualFold(repo.Owner, officialOwner) || !strings.EqualFold(repo.Name, officialName) {
		return nil, false
	}
	id, ok := strings.CutPrefix(repo.Path, "plugins/")
	if !ok || !devPluginID.MatchString(id) {
		return nil, false
	}
	dir := filepath.Join(d.dir, id)
	if st, err := os.Stat(filepath.Join(dir, "cvplugin.yaml")); err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	// The folders are inside the signed app bundle and change only with a
	// rebuild, so they stand in for GitHub's immutable releases.
	return &releases.LocalFolder{Dir: dir, Immutable: true}, true
}

// Latest implements releases.Source.
func (d devReleases) Latest(ctx context.Context, repo releases.Repo) (releases.Release, error) {
	if f, ok := d.folder(repo); ok {
		return f.Latest(ctx, repo)
	}
	return d.next.Latest(ctx, repo)
}

// Get implements releases.Source.
func (d devReleases) Get(ctx context.Context, repo releases.Repo, tag string) (releases.Release, error) {
	if f, ok := d.folder(repo); ok {
		return f.Get(ctx, repo, tag)
	}
	return d.next.Get(ctx, repo, tag)
}

// Open implements releases.Source. A file URL must point inside one of the
// bundled plugin folders; anything else goes to next.
func (d devReleases) Open(ctx context.Context, asset releases.Asset) (io.ReadCloser, error) {
	u, err := url.Parse(asset.URL)
	if err != nil || u.Scheme != "file" {
		return d.next.Open(ctx, asset)
	}
	p := filepath.Clean(u.Path)
	rel, err := filepath.Rel(d.dir, filepath.Dir(p))
	if err != nil || rel == "." || strings.Contains(rel, string(filepath.Separator)) || strings.HasPrefix(rel, "..") || !devPluginID.MatchString(rel) {
		return nil, fmt.Errorf("dev plugins: %s is outside %s", asset.Name, d.dir)
	}
	return (&releases.LocalFolder{Dir: filepath.Join(d.dir, rel)}).Open(ctx, asset)
}

// syncDevPlugins refreshes the plugins installed in every vault from the
// bundled dev-plugins folders when the bundled build differs (same id and
// version, other SHA256SUMS). Without it a vault keeps the plugin.wasm and
// daemons from whenever the plugin was added, and a rebuilt app still runs
// the old plugin. It runs at start, when every vault is locked, in a dev
// build only. The tool lock is kept; a manifest change that adds hosts or
// tools still needs the plugin removed and added again.
func syncDevPlugins(root string, lay BundleLayout) (updated []string) {
	if appVersion != "dev" || lay.Resources == "" {
		return nil
	}
	bundled := filepath.Join(lay.Resources, "dev-plugins")
	vaults, err := os.ReadDir(filepath.Join(root, "plugins"))
	if err != nil {
		return nil
	}
	for _, v := range vaults {
		if !v.IsDir() {
			continue
		}
		ids, _ := os.ReadDir(filepath.Join(root, "plugins", v.Name()))
		for _, id := range ids {
			if !id.IsDir() || !devPluginID.MatchString(id.Name()) {
				continue
			}
			src := filepath.Join(bundled, id.Name())
			want, err := os.ReadFile(filepath.Join(src, "SHA256SUMS"))
			if err != nil {
				continue
			}
			versions, _ := os.ReadDir(filepath.Join(root, "plugins", v.Name(), id.Name()))
			for _, ver := range versions {
				dst := filepath.Join(root, "plugins", v.Name(), id.Name(), ver.Name())
				have, err := os.ReadFile(filepath.Join(dst, "SHA256SUMS"))
				if err != nil || string(have) == string(want) {
					continue
				}
				if !sameVersion(filepath.Join(src, "cvplugin.yaml"), ver.Name()) {
					continue
				}
				if copyPluginFiles(src, dst) == nil {
					updated = append(updated, v.Name()+"/"+id.Name())
				}
			}
		}
	}
	return updated
}

var versionLine = regexp.MustCompile(`(?m)^version:\s*"?([0-9][^"\s]*)"?\s*$`)

func sameVersion(manifestPath, version string) bool {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return false
	}
	m := versionLine.FindSubmatch(raw)
	return m != nil && string(m[1]) == version
}

// copyPluginFiles copies every regular file of src into dst, SHA256SUMS
// last, so an interrupted copy is retried at the next start.
func copyPluginFiles(src, dst string) error {
	ents, err := os.ReadDir(src)
	if err != nil {
		return err
	}
	put := func(name string) error {
		body, err := os.ReadFile(filepath.Join(src, name))
		if err != nil {
			return err
		}
		tmp := filepath.Join(dst, name+".new")
		if err := os.WriteFile(tmp, body, 0o600); err != nil {
			return err
		}
		return os.Rename(tmp, filepath.Join(dst, name))
	}
	for _, e := range ents {
		if !e.Type().IsRegular() || e.Name() == "SHA256SUMS" {
			continue
		}
		if err := put(e.Name()); err != nil {
			return err
		}
	}
	return put("SHA256SUMS")
}
