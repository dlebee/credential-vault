package releases

import (
	"context"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/dlebee/credential-vault/spec/manifest"
)

// LocalFolder is a Source that reads one development release directory.
// The directory contains cvplugin.yaml, the other release files, and SHA256SUMS.
// Latest and Get both describe that one release. Get returns ErrNotFound when
// tag is not the release's tag.
//
// RepoID and Immutable are copied onto the Release. A development folder has
// no GitHub id of its own; leave RepoID zero unless the caller has one to record.
// Immutable is false unless the caller sets it. GitHub's immutable-release
// flag does not apply to a directory.
type LocalFolder struct {
	Dir       string
	RepoID    int64
	Immutable bool
}

var _ Source = (*LocalFolder)(nil)

// Latest implements Source. The directory's manifest must name repo.
func (f *LocalFolder) Latest(ctx context.Context, repo Repo) (Release, error) {
	return f.load(ctx, repo)
}

// Get implements Source. tag must be the directory's release tag.
func (f *LocalFolder) Get(ctx context.Context, repo Repo, tag string) (Release, error) {
	rel, err := f.load(ctx, repo)
	if err != nil {
		return Release{}, err
	}
	if tag != rel.Tag {
		return Release{}, fmt.Errorf("releases: %s: %w", tag, ErrNotFound)
	}
	return rel, nil
}

// Open implements Source. asset.URL must be the file URL of asset.Name inside Dir.
func (f *LocalFolder) Open(ctx context.Context, asset Asset) (io.ReadCloser, error) {
	if err := ctxCheck(ctx); err != nil {
		return nil, err
	}
	if f == nil {
		return nil, fmt.Errorf("releases: nil local folder")
	}
	if asset.Size < 0 {
		return nil, fmt.Errorf("releases: %s: negative size", asset.Name)
	}
	if asset.Size > MaxAssetBytes {
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, ErrTooLarge)
	}
	if err := validFileName(asset.Name); err != nil {
		return nil, err
	}
	dir, err := f.absDir()
	if err != nil {
		return nil, err
	}
	got, err := filePath(asset.URL)
	if err != nil {
		return nil, err
	}
	want := filepath.Clean(filepath.Join(dir, asset.Name))
	if got != want {
		return nil, fmt.Errorf("releases: %s is outside %s", asset.Name, dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", dir, err)
	}
	opened := false
	defer func() {
		if !opened {
			root.Close()
		}
	}()
	info, err := root.Lstat(asset.Name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("releases: %s: %w", asset.Name, ErrNotFound)
		}
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("releases: %s: symlink refused", asset.Name)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("releases: %s: not a regular file", asset.Name)
	}
	if info.Size() > MaxAssetBytes {
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, ErrTooLarge)
	}
	if info.Size() != asset.Size {
		return nil, fmt.Errorf("releases: %s: size %d, asset says %d", asset.Name, info.Size(), asset.Size)
	}
	file, err := root.Open(asset.Name)
	if err != nil {
		return nil, fmt.Errorf("releases: %s: %w", asset.Name, err)
	}
	opened = true
	return &rootFile{f: file, r: root}, nil
}

func (f *LocalFolder) load(ctx context.Context, repo Repo) (Release, error) {
	if err := ctxCheck(ctx); err != nil {
		return Release{}, err
	}
	if f == nil {
		return Release{}, fmt.Errorf("releases: nil local folder")
	}
	if f.RepoID < 0 {
		return Release{}, fmt.Errorf("releases: repository id %d is invalid", f.RepoID)
	}
	if err := validateRepo(repo); err != nil {
		return Release{}, err
	}
	dir, err := f.absDir()
	if err != nil {
		return Release{}, err
	}
	if err := VerifyDir(dir); err != nil {
		return Release{}, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return Release{}, fmt.Errorf("releases: %s: %w", dir, err)
	}
	defer root.Close()
	raw, err := readFileLimited(root, "cvplugin.yaml", MaxAssetBytes)
	if err != nil {
		return Release{}, err
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		return Release{}, fmt.Errorf("releases: cvplugin.yaml: %w", err)
	}
	for _, name := range assetNames(m) {
		if m.Assets[name] == PlaceholderDigest || strings.Contains(m.Assets[name], "\u2026") {
			return Release{}, fmt.Errorf("releases: cvplugin.yaml asset %s: %w", name, ErrPlaceholder)
		}
	}
	wantRepo := "github.com/" + repo.Owner + "/" + repo.Name
	if !strings.EqualFold(m.Repository, wantRepo) {
		return Release{}, fmt.Errorf("releases: manifest repository %s, requested %s", m.Repository, wantRepo)
	}
	if m.Path != repo.Path {
		return Release{}, fmt.Errorf("releases: manifest path %q, requested %q", m.Path, repo.Path)
	}
	tag := tagPrefix(repo) + m.Version
	if err := m.CheckTag(tag); err != nil {
		return Release{}, fmt.Errorf("releases: %w", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return Release{}, fmt.Errorf("releases: %s: %w", dir, err)
	}
	assets := make([]Asset, 0, len(entries))
	for _, e := range entries {
		info, err := e.Info()
		if err != nil {
			return Release{}, fmt.Errorf("releases: %s: %w", e.Name(), err)
		}
		assets = append(assets, Asset{
			Name: e.Name(),
			Size: info.Size(),
			URL:  fileURL(filepath.Join(dir, e.Name())),
		})
	}
	slices.SortFunc(assets, func(a, b Asset) int { return strings.Compare(a.Name, b.Name) })
	return Release{
		Tag:       tag,
		RepoID:    f.RepoID,
		Immutable: f.Immutable,
		Assets:    assets,
	}, nil
}

func assetNames(m *manifest.Manifest) []string {
	names := make([]string, 0, len(m.Assets))
	for name := range m.Assets {
		names = append(names, name)
	}
	slices.Sort(names)
	return names
}

func (f *LocalFolder) absDir() (string, error) {
	if strings.TrimSpace(f.Dir) == "" {
		return "", fmt.Errorf("releases: local folder is empty")
	}
	abs, err := filepath.Abs(f.Dir)
	if err != nil {
		return "", fmt.Errorf("releases: local folder: %w", err)
	}
	return abs, nil
}

func fileURL(abs string) string {
	p := filepath.ToSlash(abs)
	if filepath.VolumeName(abs) != "" {
		p = "/" + p // file:///C:/folder
	}
	return (&url.URL{Scheme: "file", Path: p}).String()
}

func filePath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("releases: url %q: %w", raw, err)
	}
	if u.Scheme != "file" {
		return "", fmt.Errorf("releases: url %q: %w", u.Redacted(), ErrScheme)
	}
	if u.User != nil {
		return "", fmt.Errorf("releases: file url userinfo refused")
	}
	if u.Host != "" && !strings.EqualFold(u.Host, "localhost") {
		return "", fmt.Errorf("releases: file url host %s refused", u.Host)
	}
	path := u.Path
	if rest := strings.TrimPrefix(path, "/"); filepath.VolumeName(filepath.FromSlash(rest)) != "" {
		path = rest // file:///C:/folder
	}
	p := filepath.Clean(filepath.FromSlash(path))
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("releases: file url is not absolute")
	}
	return p, nil
}

// rootFile keeps the directory handle alive until the file is closed.
type rootFile struct {
	f *os.File
	r *os.Root
}

func (rf *rootFile) Read(p []byte) (int, error) { return rf.f.Read(p) }

func (rf *rootFile) Close() error {
	err := rf.f.Close()
	if cerr := rf.r.Close(); err == nil {
		err = cerr
	}
	return err
}
