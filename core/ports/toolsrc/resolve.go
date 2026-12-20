package toolsrc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// Pin is an exact file the plugin author vouches for. Resolve records it
// and does not download it.
type Pin struct {
	Version string
	URL     string
	SHA256  string
}

// ToolSpec names a tool and either a version range or an exact pin.
// Set Range or Pin, not both. From selects the source when the tool is not
// the built-in name "kubectl": "github:owner/repo" or "pypi:name".
type ToolSpec struct {
	// Name is the tool, for example "kubectl" or "mytool".
	Name string
	// From is the source id. Empty means Name, which selects kubectl when
	// Name is "kubectl".
	From string
	// Range is a version expression understood by [ParseRange].
	Range string
	// Pin is an exact file. The author vouches for these bytes.
	Pin *Pin
	// Asset is the GitHub asset name pattern from the manifest.
	Asset string
	// Checksum is the GitHub checksums asset name pattern from the manifest.
	Checksum string
	// TagPrefix is stripped from GitHub tags before version matching.
	TagPrefix string
	// Kind is how the vault unpacks the file.
	Kind string
}

// Locked is the version written into a vault's lock file: the exact version,
// where to download it, its SHA-256, and how it was checked.
type Locked struct {
	Name       string
	Version    string
	URL        string
	SHA256     string
	VerifiedBy string
}

// Resolver resolves tools against configurable source base URLs.
// A zero Resolver uses the public dl.k8s.io, GitHub, and PyPI URLs.
// Resolver is safe for concurrent Resolve calls as long as its fields are
// not changed while calls are running.
type Resolver struct {
	// Client is used for every source request. Nil uses the default client
	// behaviour of each source (no timeout; cancel with the context).
	Client *http.Client
	// KubeBase overrides the kubectl site. Empty means https://dl.k8s.io.
	KubeBase string
	// GitHubAPI overrides the GitHub API root. Empty means https://api.github.com.
	GitHubAPI string
	// PyPIBase overrides the PyPI site. Empty means https://pypi.org.
	PyPIBase string
	// AZL3Base overrides the Azure Linux 3 repository root. Empty means
	// https://packages.microsoft.com/azurelinux/3.0/prod.
	AZL3Base string
	// AssetPattern is the GitHub asset name pattern. Empty means
	// "{tool}_{version}_linux_{arch}.tar.gz".
	AssetPattern string
	// ChecksumPattern is the GitHub checksums asset name pattern. Empty
	// means "SHA256SUMS".
	ChecksumPattern string
	// MinorLookback is passed to the kubectl source. Zero means 32.
	MinorLookback int
	// Verifier is an optional signature hook.
	//
	// TODO: no signature verifier is implemented. Nil skips the hook and
	// records the checksum source in Locked.VerifiedBy.
	Verifier Verifier
}

// Resolve locks spec for arch. arch is a Go arch name such as "arm64".
// A range is resolved by listing versions, picking the highest match, and
// locating that file. A pin is returned as given after the version, URL, and
// SHA-256 are checked for shape; the file is not downloaded.
func (r *Resolver) Resolve(ctx context.Context, spec ToolSpec, arch string) (Locked, error) {
	if r == nil {
		return Locked{}, errors.New("toolsrc: nil resolver")
	}
	if ctx == nil {
		return Locked{}, errors.New("toolsrc: nil context")
	}
	if err := ctx.Err(); err != nil {
		return Locked{}, fmt.Errorf("toolsrc: resolve %s: %w", spec.Name, err)
	}
	if !validSegment(spec.Name) {
		return Locked{}, fmt.Errorf("toolsrc: bad tool name %q", spec.Name)
	}
	if err := checkArch(arch); err != nil {
		return Locked{}, err
	}
	if spec.Pin != nil && strings.TrimSpace(spec.Range) != "" {
		return Locked{}, fmt.Errorf("toolsrc: %s: set range or pin, not both", spec.Name)
	}
	if spec.Pin != nil {
		locked, err := lockPin(spec)
		if err != nil {
			return Locked{}, err
		}
		return locked, nil
	}
	if strings.TrimSpace(spec.Range) == "" {
		return Locked{}, fmt.Errorf("toolsrc: %s: range or pin is required", spec.Name)
	}
	rng, err := ParseRange(spec.Range)
	if err != nil {
		return Locked{}, fmt.Errorf("toolsrc: %s: %w", spec.Name, err)
	}
	src, err := r.source(spec)
	if err != nil {
		return Locked{}, err
	}
	versions, err := src.Versions(ctx, spec.Name)
	if err != nil {
		return Locked{}, fmt.Errorf("toolsrc: %s: %w", spec.Name, err)
	}
	best, err := rng.Highest(versions)
	if err != nil {
		return Locked{}, fmt.Errorf("toolsrc: %s: %w", spec.Name, err)
	}
	art, err := src.Locate(ctx, spec.Name, best, arch)
	if err != nil {
		return Locked{}, fmt.Errorf("toolsrc: %s %s: %w", spec.Name, best, err)
	}
	if r.Verifier != nil {
		by, err := r.Verifier.Verify(ctx, art)
		if err != nil {
			return Locked{}, fmt.Errorf("toolsrc: %s %s signature: %w", spec.Name, best, err)
		}
		if by != "" {
			art.VerifiedBy = by
		}
	}
	if art.URL == "" || art.SHA256 == "" {
		return Locked{}, fmt.Errorf("toolsrc: %s %s: source returned an incomplete artifact", spec.Name, best)
	}
	return Locked{
		Name:       spec.Name,
		Version:    best,
		URL:        art.URL,
		SHA256:     art.SHA256,
		VerifiedBy: art.VerifiedBy,
	}, nil
}

func lockPin(spec ToolSpec) (Locked, error) {
	p := spec.Pin
	if _, err := parseVersion(p.Version); err != nil {
		return Locked{}, fmt.Errorf("toolsrc: pin %s: %w", spec.Name, err)
	}
	u, err := url.Parse(p.URL)
	if err != nil || u == nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return Locked{}, fmt.Errorf("toolsrc: pin %s: invalid url", spec.Name)
	}
	sum, err := normalizeSHA256(p.SHA256)
	if err != nil {
		return Locked{}, fmt.Errorf("toolsrc: pin %s: %w", spec.Name, err)
	}
	return Locked{
		Name:       spec.Name,
		Version:    trimV(p.Version),
		URL:        p.URL,
		SHA256:     sum,
		VerifiedBy: "pin",
	}, nil
}

func (r *Resolver) source(spec ToolSpec) (Source, error) {
	ref := strings.TrimSpace(spec.From)
	if ref == "" {
		ref = spec.Name
	}
	switch {
	case ref == "kubectl":
		return &Kubernetes{
			BaseURL:       r.KubeBase,
			Client:        r.Client,
			MinorLookback: r.MinorLookback,
		}, nil
	case strings.HasPrefix(ref, "github:"):
		owner, repo, ok := strings.Cut(strings.TrimPrefix(ref, "github:"), "/")
		if !ok || strings.Contains(repo, "/") || !validSegment(owner) || !validSegment(repo) {
			return nil, fmt.Errorf("toolsrc: bad github source %q", ref)
		}
		asset := spec.Asset
		if strings.TrimSpace(r.AssetPattern) != "" {
			asset = r.AssetPattern
		}
		sum := spec.Checksum
		if strings.TrimSpace(r.ChecksumPattern) != "" {
			sum = r.ChecksumPattern
		}
		return &GitHub{
			BaseURL:         r.GitHubAPI,
			Owner:           owner,
			Repo:            repo,
			AssetPattern:    asset,
			ChecksumPattern: sum,
			TagPrefix:       spec.TagPrefix,
			Client:          r.Client,
		}, nil
	case strings.HasPrefix(ref, "azl3:"):
		pkg := strings.TrimPrefix(ref, "azl3:")
		if strings.Contains(pkg, "/") || !validSegment(pkg) {
			return nil, fmt.Errorf("toolsrc: bad azl3 source %q", ref)
		}
		if r.fakeGitHub() && strings.TrimSpace(r.AZL3Base) == "" {
			owner, repo := azl3GitHubFallback(pkg)
			if owner == "" {
				return nil, fmt.Errorf("toolsrc: unknown azl3 package %q", pkg)
			}
			asset := spec.Asset
			if strings.TrimSpace(r.AssetPattern) != "" {
				asset = r.AssetPattern
			}
			sum := spec.Checksum
			if strings.TrimSpace(r.ChecksumPattern) != "" {
				sum = r.ChecksumPattern
			}
			return &GitHub{
				BaseURL:         r.GitHubAPI,
				Owner:           owner,
				Repo:            repo,
				AssetPattern:    asset,
				ChecksumPattern: sum,
				TagPrefix:       spec.TagPrefix,
				Client:          r.Client,
			}, nil
		}
		return &AZL3{
			BaseURL: r.AZL3Base,
			Package: pkg,
			Client:  r.Client,
		}, nil
	case strings.HasPrefix(ref, "pypi:"):
		name := strings.TrimPrefix(ref, "pypi:")
		if strings.Contains(name, "/") || !validSegment(name) {
			return nil, fmt.Errorf("toolsrc: bad pypi source %q", ref)
		}
		return &PyPI{
			BaseURL: r.PyPIBase,
			Project: name,
			Client:  r.Client,
		}, nil
	default:
		return nil, fmt.Errorf("toolsrc: unknown source %q", ref)
	}
}

func (r *Resolver) fakeGitHub() bool {
	if r == nil || strings.TrimSpace(r.GitHubAPI) == "" {
		return false
	}
	return !hostEqual(hostOf(trimBase(r.GitHubAPI, defaultGitHubAPI)), "api.github.com")
}

func azl3GitHubFallback(pkg string) (owner, repo string) {
	switch pkg {
	case "azure-cli":
		return "Azure", "azure-cli"
	case "git":
		return "git", "git"
	default:
		return "", ""
	}
}
