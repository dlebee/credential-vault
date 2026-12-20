// Package toolsrc finds a tool version inside a range and the URL of the
// file to download. Resolution runs on the machine that installs a plugin,
// never inside the vault.
package toolsrc

import (
	"context"
	"errors"
)

// ErrChecksumMissing is returned when a source does not publish a SHA-256
// for the file that would be locked.
var ErrChecksumMissing = errors.New("checksum missing")

// ErrChecksumMismatch is returned when the downloaded file's SHA-256 differs
// from the checksum the source published.
var ErrChecksumMismatch = errors.New("checksum mismatch")

// ErrNotFound is returned when the named version or file is not published.
var ErrNotFound = errors.New("not found")

// Artifact is one downloadable file for a tool version and CPU arch.
type Artifact struct {
	// URL is the absolute URL of the file.
	URL string
	// SHA256 is the lowercase hex digest the source published. Locate checks
	// the downloaded bytes against it before returning.
	SHA256 string
	// Size is the number of bytes Locate downloaded.
	Size int64
	// VerifiedBy names how the file was checked. Checksum sources use
	// "dl.k8s.io", "github:owner/repo", or "pypi:name". Signature verification
	// is not implemented; a [Verifier] may replace this.
	VerifiedBy string
}

// Source lists versions of a tool and locates one file.
// tool is the tool name (for example "kubectl" or "mytool"), not a source id.
type Source interface {
	// Versions returns the versions the source currently publishes.
	// Kubernetes returns the newest patch of each recent minor. GitHub returns
	// release tags. PyPI returns release versions. A leading "v" is removed.
	Versions(ctx context.Context, tool string) ([]string, error)
	// Locate returns the linux file for version and arch. arch is a Go arch
	// name such as "amd64" or "arm64". The checksum is verified before return.
	Locate(ctx context.Context, tool, version, arch string) (Artifact, error)
}

// Verifier checks a detached signature for an artifact.
//
// TODO: not implemented. Kubernetes, GitHub, and PyPI each sign releases
// differently, and the check is still an open hardening item. This package
// verifies published checksums only. Pass a Verifier when a caller can check
// a signature; a nil Verifier leaves [Artifact.VerifiedBy] as the checksum
// source. An error from Verify fails [Resolver.Resolve], which is how a
// missing signature is refused once a checker exists.
type Verifier interface {
	// Verify checks a signature for a. verifiedBy replaces Artifact.VerifiedBy
	// when it is not empty. A missing signature returns an error.
	Verify(ctx context.Context, a Artifact) (verifiedBy string, err error)
}
