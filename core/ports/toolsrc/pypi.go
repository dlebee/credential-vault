package toolsrc

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
)

const defaultPyPIBase = "https://pypi.org"

// PyPI reads a project from the PyPI JSON API. BaseURL defaults to
// https://pypi.org. Files are chosen in this order: a wheel whose platform
// tag matches arch, a pure-Python wheel, then an sdist. Yanked files are
// skipped. The sha256 digest in the JSON is required and checked against
// the downloaded bytes.
type PyPI struct {
	// BaseURL is the site root. Empty uses https://pypi.org.
	BaseURL string
	// Project is the distribution name, as in pypi:<name>. Required.
	Project string
	// Client is the HTTP client. Nil uses a client with no timeout; cancel
	// through the context.
	Client *http.Client
}

type pypiDoc struct {
	Info     pypiInfo              `json:"info"`
	Releases map[string][]pypiFile `json:"releases"`
}

type pypiInfo struct {
	Name         string   `json:"name"`
	Version      string   `json:"version"`
	RequiresDist []string `json:"requires_dist"`
}

type pypiFile struct {
	Filename    string `json:"filename"`
	URL         string `json:"url"`
	Size        int64  `json:"size"`
	Yanked      bool   `json:"yanked"`
	PackageType string `json:"packagetype"`
	Digests     struct {
		SHA256 string `json:"sha256"`
	} `json:"digests"`
}

// Versions implements [Source]. tool is the tool name and is not required to
// equal the distribution name. Versions are the JSON release keys that still
// have a file which is not yanked.
func (p *PyPI) Versions(ctx context.Context, tool string) ([]string, error) {
	if p == nil {
		return nil, errors.New("toolsrc: nil pypi source")
	}
	if !validSegment(tool) {
		return nil, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	doc, err := p.doc(ctx)
	if err != nil {
		return nil, err
	}
	var out []string
	for ver, files := range doc.Releases {
		canon := trimV(ver)
		if _, err := parseVersion(canon); err != nil {
			continue
		}
		if !hasUsable(files) {
			continue
		}
		out = append(out, canon)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolsrc: pypi %s: no versions", p.Project)
	}
	sort.Strings(out)
	return out, nil
}

// Locate implements [Source].
func (p *PyPI) Locate(ctx context.Context, tool, version, arch string) (Artifact, error) {
	if p == nil {
		return Artifact{}, errors.New("toolsrc: nil pypi source")
	}
	if !validSegment(tool) {
		return Artifact{}, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	if err := checkArch(arch); err != nil {
		return Artifact{}, err
	}
	canon := trimV(version)
	want, err := parseVersion(canon)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s: %w", tool, err)
	}
	doc, err := p.doc(ctx)
	if err != nil {
		return Artifact{}, err
	}
	var files []pypiFile
	found := false
	for ver, rel := range doc.Releases {
		got, err := parseVersion(ver)
		if err != nil {
			continue
		}
		if cmpVer(got, want) != 0 {
			continue
		}
		if found {
			return Artifact{}, fmt.Errorf("toolsrc: pypi %s: more than one release for %s", p.Project, canon)
		}
		found = true
		files = rel
	}
	if !found {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s: %s: %w", p.Project, canon, ErrNotFound)
	}
	file, err := pickFile(files, arch)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: %w", p.Project, canon, err)
	}
	if strings.TrimSpace(file.Digests.SHA256) == "" {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s %s: %w", p.Project, canon, file.Filename, ErrChecksumMissing)
	}
	hash, err := normalizeSHA256(file.Digests.SHA256)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: %w", p.Project, canon, err)
	}
	client := p.http()
	bin, err := get(ctx, client, file.URL, p.allowDownload())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: %w", p.Project, canon, ErrNotFound)
		}
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: %w", p.Project, canon, err)
	}
	if file.Size > 0 && int64(len(bin.body)) != file.Size {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: size %d, published %d", p.Project, canon, len(bin.body), file.Size)
	}
	if err := verifySHA256(bin.body, hash); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: pypi %s %s: %w", p.Project, canon, err)
	}
	return Artifact{
		URL:        file.URL,
		SHA256:     hash,
		Size:       int64(len(bin.body)),
		VerifiedBy: "pypi:" + p.Project,
	}, nil
}

func (p *PyPI) doc(ctx context.Context) (pypiDoc, error) {
	if !validSegment(p.Project) {
		return pypiDoc{}, fmt.Errorf("toolsrc: bad pypi project %q", p.Project)
	}
	base := trimBase(p.BaseURL, defaultPyPIBase)
	u := base + "/pypi/" + url.PathEscape(p.Project) + "/json"
	res, err := get(ctx, p.http(), u, nil)
	if err != nil {
		return pypiDoc{}, fmt.Errorf("toolsrc: pypi %s: %w", p.Project, err)
	}
	var doc pypiDoc
	if err := json.Unmarshal(res.body, &doc); err != nil {
		return pypiDoc{}, fmt.Errorf("toolsrc: pypi %s: %w", p.Project, err)
	}
	if doc.Releases == nil {
		return pypiDoc{}, fmt.Errorf("toolsrc: pypi %s: response has no releases", p.Project)
	}
	return doc, nil
}

func (p *PyPI) http() *http.Client {
	return lockedClient(p.Client, allowHost(hostOf(trimBase(p.BaseURL, defaultPyPIBase)), p.extraHosts()...))
}

func (p *PyPI) allowDownload() func(string) bool {
	return allowHost(hostOf(trimBase(p.BaseURL, defaultPyPIBase)), p.extraHosts()...)
}

func (p *PyPI) extraHosts() []string {
	if hostEqual(hostOf(trimBase(p.BaseURL, defaultPyPIBase)), "pypi.org") {
		return []string{"files.pythonhosted.org"}
	}
	return nil
}

func hasUsable(files []pypiFile) bool {
	for _, f := range files {
		if !f.Yanked && (f.PackageType == "bdist_wheel" || f.PackageType == "sdist") {
			return true
		}
	}
	return false
}

func pickFile(files []pypiFile, arch string) (pypiFile, error) {
	var archWheels, pure, sdists []pypiFile
	for _, f := range files {
		if f.Yanked {
			continue
		}
		switch f.PackageType {
		case "bdist_wheel":
			plat, ok := wheelPlatform(f.Filename)
			if !ok {
				continue
			}
			if plat == "any" {
				pure = append(pure, f)
			} else if platformMatches(plat, arch) {
				archWheels = append(archWheels, f)
			}
		case "sdist":
			sdists = append(sdists, f)
		}
	}
	choose := func(list []pypiFile) pypiFile {
		sort.Slice(list, func(i, j int) bool { return list[i].Filename > list[j].Filename })
		return list[0]
	}
	switch {
	case len(archWheels) > 0:
		return choose(archWheels), nil
	case len(pure) > 0:
		return choose(pure), nil
	case len(sdists) > 0:
		return choose(sdists), nil
	default:
		return pypiFile{}, fmt.Errorf("%w: no file for linux/%s", ErrNotFound, arch)
	}
}

func wheelPlatform(filename string) (string, bool) {
	name := strings.TrimSuffix(filename, ".whl")
	if name == filename {
		return "", false
	}
	parts := strings.Split(name, "-")
	if len(parts) < 5 {
		return "", false
	}
	return parts[len(parts)-1], true
}

func platformMatches(platform, arch string) bool {
	tokens, ok := archTokens[arch]
	if !ok {
		return false
	}
	for _, token := range tokens {
		if platform == token || strings.Contains(platform, "_"+token) || strings.Contains(platform, "."+token) {
			return true
		}
	}
	return false
}

var archTokens = map[string][]string{
	"amd64":   {"x86_64", "amd64"},
	"arm64":   {"aarch64", "arm64"},
	"386":     {"i686", "i386"},
	"arm":     {"armv7l"},
	"ppc64le": {"ppc64le"},
	"s390x":   {"s390x"},
}
