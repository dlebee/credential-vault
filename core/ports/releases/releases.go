// Package releases reads plugin releases and checks them against SHA256SUMS.
//
// A plugin release is the set of files published for one tag: cvplugin.yaml,
// the assets it names, and SHA256SUMS. Tags are v<version> for a repository
// that holds one plugin, and <path>/v<version> when several plugins share a
// repository. Latest picks the greatest semver with that prefix. It does not
// ask GitHub for the single release marked latest.
//
// GitHub talks to the releases API. LocalFolder reads a directory laid out
// the same way, for development. Verify checks a directory or a set of files
// the caller already downloaded. Neither implementation imports a fake.
package releases

import (
	"context"
	"errors"
	"io"
)

// MaxAssetBytes is the most bytes Open or Verify will accept from one file.
const MaxAssetBytes int64 = 256 << 20

// SumsName is the checksum file in a release directory and in a GitHub release.
const SumsName = "SHA256SUMS"

// PlaceholderDigest is the digest written in the sample manifests.
// It is the seven characters "sha256:" followed by U+2026 HORIZONTAL ELLIPSIS.
// It is not a checksum. Verify refuses it.
const PlaceholderDigest = "sha256:\u2026"

// Sentinel errors. Callers wrap them with context; use errors.Is.
var (
	// ErrNotFound means the repository or the tag is not published.
	// A draft tag is not published.
	ErrNotFound = errors.New("not found")
	// ErrRepoID means the repository's numeric id is not the id the caller pinned.
	ErrRepoID = errors.New("repository id mismatch")
	// ErrPlaceholder means a digest is PlaceholderDigest.
	ErrPlaceholder = errors.New("placeholder digest")
	// ErrChecksum means a file's SHA-256 does not match SHA256SUMS.
	ErrChecksum = errors.New("checksum mismatch")
	// ErrExtra means a file is present and SHA256SUMS does not list it.
	ErrExtra = errors.New("extra file")
	// ErrMissing means SHA256SUMS lists a file that is not present.
	ErrMissing = errors.New("missing file")
	// ErrTooLarge means a file is larger than MaxAssetBytes.
	ErrTooLarge = errors.New("asset too large")
	// ErrScheme means a URL is not https, or a redirect left https.
	ErrScheme = errors.New("url scheme refused")
	// ErrAmbiguous means two tags share a semver precedence, so there is no newest.
	// Build metadata does not affect precedence, so v1.2.3 and v1.2.3+build tie.
	ErrAmbiguous = errors.New("ambiguous version")
)

// Repo is a plugin's place in a GitHub repository.
// Path is empty when the repository holds one plugin. Tags are then v<version>.
// When Path is set, tags are <path>/v<version>.
type Repo struct {
	// Owner is the GitHub user or organization.
	Owner string
	// Name is the repository name, without a trailing .git.
	Name string
	// Path is the plugin folder inside the repository. Empty means the
	// repository holds this plugin alone.
	Path string
}

// Release is one published plugin release.
type Release struct {
	// Tag is the git tag, v<version> or <path>/v<version>.
	Tag string
	// RepoID is the GitHub repository's numeric id.
	// LocalFolder copies LocalFolder.RepoID, which is zero unless the caller sets it.
	RepoID int64
	// Immutable reports GitHub's immutable-release flag.
	// A false value means the release was not marked immutable.
	// LocalFolder copies LocalFolder.Immutable.
	Immutable bool
	// Assets are the files of the release, including SHA256SUMS when it is published.
	Assets []Asset
}

// Asset is one file in a release.
type Asset struct {
	// Name is the file name, one path segment.
	Name string
	// Size is the published byte length.
	Size int64
	// URL is the download URL. LocalFolder uses a file URL inside its directory.
	URL string
}

// Source lists releases and opens their files.
type Source interface {
	// Latest returns the newest semver release whose tag uses repo's prefix.
	// It does not use GitHub's single "latest" release.
	Latest(ctx context.Context, repo Repo) (Release, error)
	// Get returns the release published at tag.
	Get(ctx context.Context, repo Repo, tag string) (Release, error)
	// Open reads asset. The caller closes the body.
	Open(ctx context.Context, asset Asset) (io.ReadCloser, error)
}

func ctxCheck(ctx context.Context) error {
	if ctx == nil {
		return errors.New("releases: nil context")
	}
	return ctx.Err()
}

func (r Repo) label() string {
	if r.Path == "" {
		return r.Owner + "/" + r.Name
	}
	return r.Owner + "/" + r.Name + " " + r.Path
}
