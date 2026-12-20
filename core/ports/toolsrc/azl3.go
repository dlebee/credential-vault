package toolsrc

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"
)

const defaultAZL3Base = "https://packages.microsoft.com/azurelinux/3.0/prod"

// AZL3 reads one package from the Azure Linux 3 repositories on
// packages.microsoft.com. Versions come from repomd.xml and primary.xml.
// The SHA-256 in primary.xml is required and checked against the RPM.
type AZL3 struct {
	// BaseURL is the repository root. Empty uses the public Azure Linux 3
	// prod tree.
	BaseURL string
	// Package is the RPM name, as in azl3:<package>. Required.
	Package string
	// Client is the HTTP client. Nil uses a client with no timeout.
	Client *http.Client
}

type azl3Pkg struct {
	Name    string
	Arch    string
	Ver     string
	Rel     string
	SHA256  string
	Size    int64
	Href    string
	Repo    string
	RPMArch string
}

// Versions implements [Source]. It returns the RPM version (not the
// release) of every matching package. Duplicate versions keep the first.
func (a *AZL3) Versions(ctx context.Context, tool string) ([]string, error) {
	if a == nil {
		return nil, errors.New("toolsrc: nil azl3 source")
	}
	if !validSegment(tool) {
		return nil, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	pkgs, err := a.packages(ctx, "arm64")
	if err != nil {
		// Versions does not take an arch; list from aarch64 and fall back
		// to x86_64 if the first repo set is empty.
		pkgs, err = a.packages(ctx, "amd64")
		if err != nil {
			return nil, err
		}
	}
	var out []string
	seen := map[string]bool{}
	for _, p := range pkgs {
		if _, err := parseVersion(p.Ver); err != nil {
			continue
		}
		if seen[p.Ver] {
			continue
		}
		seen[p.Ver] = true
		out = append(out, p.Ver)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("toolsrc: azl3 %s: no versions", a.Package)
	}
	return out, nil
}

// Locate implements [Source]. It picks the highest release of version for
// arch, downloads the RPM, and checks the published SHA-256.
func (a *AZL3) Locate(ctx context.Context, tool, version, arch string) (Artifact, error) {
	if a == nil {
		return Artifact{}, errors.New("toolsrc: nil azl3 source")
	}
	if !validSegment(tool) {
		return Artifact{}, fmt.Errorf("toolsrc: bad tool name %q", tool)
	}
	if err := checkArch(arch); err != nil {
		return Artifact{}, err
	}
	canon := trimV(version)
	if _, err := parseVersion(canon); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s: %w", tool, err)
	}
	pkgs, err := a.packages(ctx, arch)
	if err != nil {
		return Artifact{}, err
	}
	var best *azl3Pkg
	for i := range pkgs {
		if pkgs[i].Ver != canon {
			continue
		}
		if best == nil || rpmRelGreater(pkgs[i].Rel, best.Rel) {
			best = &pkgs[i]
		}
	}
	if best == nil {
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s: %s: %w", a.Package, canon, ErrNotFound)
	}
	hash, err := normalizeSHA256(best.SHA256)
	if err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s %s: %w", a.Package, canon, err)
	}
	fileURL := a.packageURL(best)
	bin, err := get(ctx, a.http(), fileURL, a.allowDownload())
	if err != nil {
		if errors.Is(err, ErrNotFound) {
			return Artifact{}, fmt.Errorf("toolsrc: azl3 %s %s: %w", a.Package, canon, ErrNotFound)
		}
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s %s: %w", a.Package, canon, err)
	}
	if best.Size > 0 && int64(len(bin.body)) != best.Size {
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s %s: size %d, published %d", a.Package, canon, len(bin.body), best.Size)
	}
	if err := verifySHA256(bin.body, hash); err != nil {
		return Artifact{}, fmt.Errorf("toolsrc: azl3 %s %s: %w", a.Package, canon, err)
	}
	return Artifact{
		URL:        fileURL,
		SHA256:     hash,
		Size:       int64(len(bin.body)),
		VerifiedBy: "azl3:" + a.Package,
	}, nil
}

func (a *AZL3) packages(ctx context.Context, arch string) ([]azl3Pkg, error) {
	if !validSegment(a.Package) {
		return nil, fmt.Errorf("toolsrc: bad azl3 package %q", a.Package)
	}
	rpmArch, err := azl3Arch(arch)
	if err != nil {
		return nil, err
	}
	var all []azl3Pkg
	var last error
	for _, repo := range []string{"ms-oss", "base"} {
		pkgs, err := a.repoPackages(ctx, repo, rpmArch)
		if err != nil {
			last = err
			continue
		}
		all = append(all, pkgs...)
	}
	if len(all) == 0 {
		if last != nil {
			return nil, last
		}
		return nil, fmt.Errorf("toolsrc: azl3 %s: %w", a.Package, ErrNotFound)
	}
	return all, nil
}

func (a *AZL3) repoPackages(ctx context.Context, repo, rpmArch string) ([]azl3Pkg, error) {
	base := trimBase(a.BaseURL, defaultAZL3Base)
	repomdURL := base + "/" + repo + "/" + rpmArch + "/repodata/repomd.xml"
	res, err := get(ctx, a.http(), repomdURL, nil)
	if err != nil {
		return nil, fmt.Errorf("toolsrc: azl3 %s %s: %w", repo, rpmArch, err)
	}
	href, err := primaryHref(res.body)
	if err != nil {
		return nil, fmt.Errorf("toolsrc: azl3 %s %s: %w", repo, rpmArch, err)
	}
	primURL := base + "/" + repo + "/" + rpmArch + "/" + href
	prim, err := get(ctx, a.http(), primURL, a.allowDownload())
	if err != nil {
		return nil, fmt.Errorf("toolsrc: azl3 %s %s primary: %w", repo, rpmArch, err)
	}
	raw, err := maybeGunzip(prim.body)
	if err != nil {
		return nil, fmt.Errorf("toolsrc: azl3 %s %s primary: %w", repo, rpmArch, err)
	}
	return parsePrimary(raw, a.Package, repo, rpmArch)
}

func (a *AZL3) packageURL(p *azl3Pkg) string {
	base := trimBase(a.BaseURL, defaultAZL3Base)
	return base + "/" + p.Repo + "/" + p.RPMArch + "/" + strings.TrimPrefix(p.Href, "/")
}

func (a *AZL3) http() *http.Client {
	return lockedClient(a.Client, allowHost(hostOf(trimBase(a.BaseURL, defaultAZL3Base))))
}

func (a *AZL3) allowDownload() func(string) bool {
	return allowHost(hostOf(trimBase(a.BaseURL, defaultAZL3Base)))
}

func azl3Arch(arch string) (string, error) {
	switch arch {
	case "arm64":
		return "aarch64", nil
	case "amd64":
		return "x86_64", nil
	default:
		return "", fmt.Errorf("toolsrc: azl3: arch %q is not arm64 or amd64", arch)
	}
}

func primaryHref(repomd []byte) (string, error) {
	dec := xml.NewDecoder(bytes.NewReader(repomd))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || localName(se.Name) != "data" {
			continue
		}
		if attr(se, "type") != "primary" {
			continue
		}
		for {
			inner, err := dec.Token()
			if err != nil {
				return "", err
			}
			if end, ok := inner.(xml.EndElement); ok && localName(end.Name) == "data" {
				break
			}
			st, ok := inner.(xml.StartElement)
			if !ok || localName(st.Name) != "location" {
				continue
			}
			href := attr(st, "href")
			if href == "" || strings.Contains(href, "..") {
				return "", errors.New("bad primary location")
			}
			return href, nil
		}
	}
	return "", errors.New("repomd has no primary location")
}

func parsePrimary(raw []byte, want, repo, rpmArch string) ([]azl3Pkg, error) {
	dec := xml.NewDecoder(bytes.NewReader(raw))
	var out []azl3Pkg
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		se, ok := tok.(xml.StartElement)
		if !ok || localName(se.Name) != "package" {
			continue
		}
		pkg, err := readPackage(dec, se)
		if err != nil {
			return nil, err
		}
		if pkg.Name != want {
			continue
		}
		if pkg.Arch != rpmArch && pkg.Arch != "noarch" {
			continue
		}
		pkg.Repo = repo
		pkg.RPMArch = rpmArch
		out = append(out, pkg)
	}
	return out, nil
}

func readPackage(dec *xml.Decoder, start xml.StartElement) (azl3Pkg, error) {
	var pkg azl3Pkg
	for {
		tok, err := dec.Token()
		if err != nil {
			return azl3Pkg{}, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			switch localName(t.Name) {
			case "name":
				pkg.Name = readChar(dec)
			case "arch":
				pkg.Arch = readChar(dec)
			case "version":
				pkg.Ver = attr(t, "ver")
				pkg.Rel = attr(t, "rel")
			case "checksum":
				if attr(t, "type") == "sha256" {
					pkg.SHA256 = readChar(dec)
				}
			case "size":
				fmt.Sscanf(attr(t, "package"), "%d", &pkg.Size)
			case "location":
				pkg.Href = attr(t, "href")
			}
		case xml.EndElement:
			if localName(t.Name) == "package" {
				if pkg.Href == "" {
					pkg.Href = "Packages/" + string(pkg.Name[0]) + "/" + path.Base(pkg.Name)
				}
				return pkg, nil
			}
		}
	}
}

func readChar(dec *xml.Decoder) string {
	var b strings.Builder
	for {
		tok, err := dec.Token()
		if err != nil {
			return strings.TrimSpace(b.String())
		}
		switch t := tok.(type) {
		case xml.CharData:
			b.Write(t)
		case xml.EndElement:
			return strings.TrimSpace(b.String())
		}
	}
}

func localName(n xml.Name) string {
	if n.Local != "" {
		return n.Local
	}
	return n.Space
}

func attr(se xml.StartElement, name string) string {
	for _, a := range se.Attr {
		if a.Name.Local == name || a.Name.Space == name {
			return a.Value
		}
	}
	return ""
}

func maybeGunzip(body []byte) ([]byte, error) {
	if len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer zr.Close()
		return io.ReadAll(io.LimitReader(zr, maxBody+1))
	}
	return body, nil
}

func rpmRelGreater(a, b string) bool {
	as := splitRPM(a)
	bs := splitRPM(b)
	n := len(as)
	if len(bs) > n {
		n = len(bs)
	}
	for i := 0; i < n; i++ {
		var x, y string
		if i < len(as) {
			x = as[i]
		}
		if i < len(bs) {
			y = bs[i]
		}
		if x == y {
			continue
		}
		xn, xok := atoiOK(x)
		yn, yok := atoiOK(y)
		if xok && yok {
			return xn > yn
		}
		return x > y
	}
	return false
}

func splitRPM(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == '.' || r == '-' || r == '_'
	})
}

func atoiOK(s string) (int, bool) {
	if s == "" {
		return 0, false
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return 0, false
		}
		n = n*10 + int(c-'0')
	}
	return n, true
}
