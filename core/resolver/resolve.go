package resolver

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/manifest"
)

// Options controls [Resolve]. The zero value resolves against the public
// tool sites and installs no optional tools.
type Options struct {
	// IncludeOptional names optional tools to lock. A true value locks that
	// tool. A false value leaves it out. Every key must be an optional tool
	// on the manifest; a required tool or an unknown name is an error.
	// Nil locks no optional tools.
	IncludeOptional map[string]bool
	// Sources resolves ranges and checks pin shape. Nil uses the public
	// dl.k8s.io, GitHub, and PyPI endpoints. Tests point this at local servers.
	Sources *toolsrc.Resolver
}

// Lock is one plugin's tools resolved for one CPU arch.
type Lock struct {
	// Plugin is the manifest id.
	Plugin string `json:"plugin"`
	// Version is the plugin release, without a leading v.
	Version string `json:"version"`
	// Arch is the Go arch the files were resolved for, such as "arm64".
	Arch string `json:"arch"`
	// Tools are the locked files, sorted by name. Empty is a plugin with no tools.
	Tools []Locked `json:"tools"`
}

// Locked is one tool file to download and install.
type Locked struct {
	// Name is the tool, such as "kubectl".
	Name string `json:"name"`
	// Version is the exact version, without a leading v.
	Version string `json:"version"`
	// URL is where [Fetch] downloads the file.
	URL string `json:"url"`
	// SHA256 is the lowercase hex digest of the file, without a sha256: prefix.
	SHA256 string `json:"sha256"`
	// Size is the file length in bytes observed while resolving a range.
	// Zero means the length was not observed. Pins are not downloaded until
	// [Fetch], so a pin's Size is zero.
	Size int64 `json:"size,omitempty"`
	// VerifiedBy names who vouched for the digest: "dl.k8s.io",
	// "github:owner/repo", "pypi:name", or "pin" when the manifest author
	// supplied the digest. Empty is refused.
	VerifiedBy string `json:"verifiedBy"`
	// Range is the manifest constraint this file must keep satisfying.
	// A pin stores its exact version, which only matches that version.
	Range string `json:"range"`
	// Optional is true when the manifest marks the tool optional. The tool
	// is in the lock only because the caller asked for it.
	Optional bool `json:"optional,omitempty"`
	// Kind is how the vault unpacks the file. Empty means a binary.
	Kind string `json:"kind,omitempty"`
	// Member is the executable path inside a tar.gz, zip, or rpm.
	Member string `json:"member,omitempty"`
	// Entry is the Python module for a wheel.
	Entry string `json:"entry,omitempty"`
	// Files are extra hashed wheels a PyPI tool needs.
	Files []LockedFile `json:"files,omitempty"`
}

// LockedFile is one extra download that belongs to a locked tool.
type LockedFile struct {
	// Name is the published file name.
	Name string `json:"name"`
	// URL is where the file is downloaded.
	URL string `json:"url"`
	// SHA256 is the lowercase hex digest.
	SHA256 string `json:"sha256"`
	// Size is the file length in bytes.
	Size int64 `json:"size,omitempty"`
}

// Resolve locks m's tools for arch. arch is a Go arch name such as "arm64".
// A range becomes the newest published file inside it. A pin is recorded
// after its version, URL, and SHA-256 are checked, and is not downloaded.
// A tool whose source publishes no checksum, or whose checksum does not
// match the file, is refused. Optional tools are included only when
// opts.IncludeOptional names them.
func Resolve(ctx context.Context, m *manifest.Manifest, arch string, opts Options) (Lock, error) {
	if ctx == nil {
		return Lock{}, errors.New("resolver: nil context")
	}
	if err := ctx.Err(); err != nil {
		return Lock{}, fmt.Errorf("resolver: %w", err)
	}
	if m == nil {
		return Lock{}, errors.New("resolver: nil manifest")
	}
	if !validID(m.ID) {
		return Lock{}, fmt.Errorf("resolver: bad plugin id %q", m.ID)
	}
	if !validText(m.Version) {
		return Lock{}, fmt.Errorf("resolver: %s: bad plugin version %q", m.ID, m.Version)
	}
	if err := checkArch(arch); err != nil {
		return Lock{}, err
	}
	names, err := selectTools(m, opts.IncludeOptional)
	if err != nil {
		return Lock{}, err
	}
	src := toolsrc.Resolver{}
	if opts.Sources != nil {
		src = *opts.Sources
	}
	client, spy := spyClient(src.Client)
	src.Client = client

	lock := Lock{
		Plugin:  m.ID,
		Version: m.Version,
		Arch:    arch,
		Tools:   make([]Locked, 0, len(names)),
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return Lock{}, fmt.Errorf("resolver: %s: %w", m.ID, err)
		}
		tool := m.Tools[name]
		spec, err := specFor(name, tool)
		if err != nil {
			return Lock{}, fmt.Errorf("resolver: %s: %w", m.ID, err)
		}
		got, err := src.Resolve(ctx, spec, arch)
		if err != nil {
			return Lock{}, fmt.Errorf("resolver: %s: %w", m.ID, err)
		}
		if got.SHA256 == "" || got.VerifiedBy == "" {
			return Lock{}, fmt.Errorf("resolver: %s %s: %w", m.ID, name, toolsrc.ErrChecksumMissing)
		}
		item := Locked{
			Name:       got.Name,
			Version:    got.Version,
			URL:        got.URL,
			SHA256:     got.SHA256,
			VerifiedBy: got.VerifiedBy,
			Range:      tool.Version,
			Optional:   tool.Optional,
			Kind:       inferKind(tool, got.URL),
			Member:     expandMember(tool.Member, name, got.Version, arch),
			Entry:      tool.Entry,
		}
		if n, ok := spy.fileSize(got.URL); ok {
			item.Size = n
		}
		if strings.HasPrefix(tool.From, "pypi:") {
			files, err := pypiDeps(ctx, src, tool, got.Version, arch)
			if err != nil {
				return Lock{}, fmt.Errorf("resolver: %s: %w", m.ID, err)
			}
			item.Files = files
			if item.Kind == "" {
				item.Kind = "wheel"
			}
		}
		lock.Tools = append(lock.Tools, item)
	}
	return lock, nil
}

func selectTools(m *manifest.Manifest, include map[string]bool) ([]string, error) {
	tools := m.Tools
	if tools == nil {
		tools = map[string]manifest.Tool{}
	}
	asked := make([]string, 0, len(include))
	for name := range include {
		asked = append(asked, name)
	}
	sort.Strings(asked)
	for _, name := range asked {
		if !validID(name) {
			return nil, fmt.Errorf("resolver: %s: optional tool name %q is invalid", m.ID, name)
		}
		tool, ok := tools[name]
		if !ok {
			return nil, fmt.Errorf("resolver: %s: no tool %q", m.ID, name)
		}
		if !tool.Optional {
			return nil, fmt.Errorf("resolver: %s: %s is not optional", m.ID, name)
		}
	}
	selected := make([]string, 0, len(tools))
	for name, tool := range tools {
		if tool.Optional {
			if include[name] {
				selected = append(selected, name)
			}
			continue
		}
		selected = append(selected, name)
	}
	sort.Strings(selected)
	return selected, nil
}

func specFor(name string, tool manifest.Tool) (toolsrc.ToolSpec, error) {
	if strings.TrimSpace(tool.Version) == "" {
		return toolsrc.ToolSpec{}, fmt.Errorf("tool %s: version is required", name)
	}
	if tool.From != "" && (tool.URL != "" || tool.SHA256 != "") {
		return toolsrc.ToolSpec{}, fmt.Errorf("tool %s: set from or url, not both", name)
	}
	if tool.URL != "" || tool.SHA256 != "" {
		if tool.URL == "" || tool.SHA256 == "" {
			return toolsrc.ToolSpec{}, fmt.Errorf("tool %s: a pin needs url and sha256", name)
		}
		return toolsrc.ToolSpec{
			Name: name,
			Pin: &toolsrc.Pin{
				Version: tool.Version,
				URL:     tool.URL,
				SHA256:  tool.SHA256,
			},
		}, nil
	}
	return toolsrc.ToolSpec{
		Name:      name,
		From:      tool.From,
		Range:     tool.Version,
		Asset:     tool.Asset,
		Checksum:  tool.Checksum,
		TagPrefix: tool.TagPrefix,
		Kind:      tool.Kind,
	}, nil
}

func inferKind(tool manifest.Tool, rawURL string) string {
	if tool.Kind != "" {
		return tool.Kind
	}
	switch {
	case strings.HasPrefix(tool.From, "azl3:"):
		return "rpm"
	case strings.HasPrefix(tool.From, "pypi:"):
		return "wheel"
	case strings.HasSuffix(rawURL, ".tar.gz"):
		return "tar.gz"
	case strings.HasSuffix(rawURL, ".zip"):
		return "zip"
	case strings.HasSuffix(rawURL, ".rpm"):
		return "rpm"
	case strings.HasSuffix(rawURL, ".whl"):
		return "wheel"
	default:
		return "binary"
	}
}

func expandMember(member, tool, version, arch string) string {
	if member == "" {
		return ""
	}
	return strings.NewReplacer(
		"{tool}", tool,
		"{name}", tool,
		"{version}", version,
		"{arch}", arch,
		"{os}", "linux",
	).Replace(member)
}

func pypiDeps(ctx context.Context, src toolsrc.Resolver, tool manifest.Tool, version, arch string) ([]LockedFile, error) {
	name := strings.TrimPrefix(tool.From, "pypi:")
	p := &toolsrc.PyPI{BaseURL: src.PyPIBase, Project: name, Client: src.Client}
	deps, err := p.ResolveDeps(ctx, version, arch)
	if err != nil {
		return nil, err
	}
	if len(deps) == 0 {
		return nil, nil
	}
	out := make([]LockedFile, 0, len(deps))
	for _, d := range deps {
		out = append(out, LockedFile{Name: d.Filename, URL: d.URL, SHA256: d.SHA256, Size: d.Size})
	}
	return out, nil
}

func checkArch(arch string) error {
	if err := archError(arch); err != nil {
		return fmt.Errorf("resolver: %w", err)
	}
	return nil
}

func archError(arch string) error {
	if arch == "" {
		return errors.New("arch is empty")
	}
	if !validToken(arch) {
		return fmt.Errorf("bad arch %q", arch)
	}
	return nil
}

func validID(s string) bool {
	if s == "" || s[0] == '-' || s[len(s)-1] == '-' {
		return false
	}
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func validToken(s string) bool {
	if s == "" || s == "." || s == ".." || len(s) > 200 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '-':
		default:
			return false
		}
	}
	return true
}

func validText(s string) bool {
	if s == "" || len(s) > 200 || strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	return true
}

func checkURL(raw string) error {
	if raw == "" || strings.ContainsAny(raw, " \t\r\n") {
		return fmt.Errorf("invalid url %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid url %q", raw)
	}
	return nil
}
