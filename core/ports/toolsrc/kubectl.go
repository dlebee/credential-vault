package toolsrc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

const defaultKubeBase = "https://dl.k8s.io"

// Kubernetes reads kubectl versions from a dl.k8s.io-compatible site.
// BaseURL defaults to https://dl.k8s.io. The client follows redirects only
// back to that host, plus the public CDN hosts when the base is dl.k8s.io.
type Kubernetes struct {
	// BaseURL is the site root, without a trailing path. Empty uses dl.k8s.io.
	BaseURL string
	// Client is the HTTP client. Nil uses a client with no timeout; cancel
	// through the context. Redirects are limited to the base host.
	Client *http.Client
	// MinorLookback is how many minor lines to read, counting back from the
	// version in stable.txt and including that minor. Zero means 32.
	// Versions returns only the newest patch of each of those minors.
	MinorLookback int
}

// Versions implements [Source]. tool must be "kubectl".
func (k *Kubernetes) Versions(ctx context.Context, tool string) ([]string, error) {
	if k == nil {
		return nil, errors.New("toolsrc: nil kubernetes source")
	}
	if tool != "kubectl" {
		return nil, fmt.Errorf("toolsrc: kubernetes source has no tool %q", tool)
	}
	base := trimBase(k.BaseURL, defaultKubeBase)
	client := k.http(base)
	body, err := get(ctx, client, base+"/release/stable.txt", nil)
	if err != nil {
		return nil, fmt.Errorf("toolsrc: kubectl stable.txt: %w", err)
	}
	latest, err := parseVersion(string(body.body))
	if err != nil {
		return nil, fmt.Errorf("toolsrc: kubectl stable.txt: %w", err)
	}
	look := k.MinorLookback
	if look <= 0 {
		look = 32
	}
	out := []string{}
	seen := map[string]bool{}
	add := func(text string) error {
		text = trimV(text)
		if text == "" {
			return errors.New("toolsrc: kubectl: empty version")
		}
		if _, err := parseVersion(text); err != nil {
			return fmt.Errorf("toolsrc: kubectl: %w", err)
		}
		if seen[text] {
			return nil
		}
		seen[text] = true
		out = append(out, text)
		return nil
	}
	if err := add(string(body.body)); err != nil {
		return nil, err
	}
	start := latest.minor
	floor := start - (look - 1)
	if floor < 0 {
		floor = 0
	}
	for m := start; m >= floor; m-- {
		u := fmt.Sprintf("%s/release/stable-%d.%d.txt", base, latest.major, m)
		b, err := get(ctx, client, u, nil)
		if err != nil {
			if errors.Is(err, ErrNotFound) {
				continue
			}
			return nil, fmt.Errorf("toolsrc: kubectl stable-%d.%d.txt: %w", latest.major, m, err)
		}
		if err := add(string(b.body)); err != nil {
			return nil, err
		}
	}
	if len(out) == 0 {
		return nil, errors.New("toolsrc: kubectl: no versions")
	}
	return out, nil
}

// Locate implements [Source]. It downloads kubectl and its .sha256 file.
func (k *Kubernetes) Locate(ctx context.Context, tool, version, arch string) (Artifact, error) {
	if k == nil {
		return Artifact{}, errors.New("toolsrc: nil kubernetes source")
	}
	if tool != "kubectl" {
		return Artifact{}, fmt.Errorf("toolsrc: kubernetes source has no tool %q", tool)
	}
	if err := checkArch(arch); err != nil {
		return Artifact{}, err
	}
	canon := trimV(version)
	if _, err := parseVersion(canon); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: kubectl: %w", err)
	}
	base := trimBase(k.BaseURL, defaultKubeBase)
	client := k.http(base)
	file := base + "/release/v" + canon + "/bin/linux/" + arch + "/kubectl"
	bin, err := get(ctx, client, file, nil)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: kubectl %s linux/%s: %w", canon, arch, ErrNotFound)
		}
		return Artifact{}, fmt.Errorf("toolsrc: kubectl %s: %w", canon, err)
	}
	sumBody, err := get(ctx, client, file+".sha256", nil)
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: kubectl %s linux/%s: %w", canon, arch, ErrChecksumMissing)
		}
		return Artifact{}, fmt.Errorf("toolsrc: kubectl %s checksum: %w", canon, err)
	}
	named, bare, err := parseSumFile(string(sumBody.body))
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: kubectl %s: %w", canon, err)
	}
	hash, err := lookupSum(named, bare, "kubectl")
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: kubectl %s linux/%s: %w", canon, arch, err)
	}
	if err := verifySHA256(bin.body, hash); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: kubectl %s linux/%s: %w", canon, arch, err)
	}
	return Artifact{
		URL:        file,
		SHA256:     hash,
		Size:       int64(len(bin.body)),
		VerifiedBy: "dl.k8s.io",
	}, nil
}

func (k *Kubernetes) http(base string) *http.Client {
	extra := []string{}
	if hostEqual(hostOf(base), "dl.k8s.io") {
		extra = []string{"cdn.dl.k8s.io", "storage.googleapis.com"}
	}
	return lockedClient(k.Client, allowHost(hostOf(base), extra...))
}
