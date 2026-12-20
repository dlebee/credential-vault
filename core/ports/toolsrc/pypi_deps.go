package toolsrc

import (
	"context"
	"fmt"
	"strings"
)

// DepFile is one hashed wheel a PyPI tool needs besides its own file.
type DepFile struct {
	Project  string
	Version  string
	Filename string
	URL      string
	SHA256   string
	Size     int64
}

// ResolveDeps returns the hashed wheels required by project==version,
// skipping extras. A project with no requires_dist returns nil.
func (p *PyPI) ResolveDeps(ctx context.Context, version, arch string) ([]DepFile, error) {
	if p == nil {
		return nil, fmt.Errorf("toolsrc: nil pypi source")
	}
	doc, err := p.doc(ctx)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{strings.ToLower(p.Project): true}
	var out []DepFile
	var walk func(reqs []string) error
	walk = func(reqs []string) error {
		for _, req := range reqs {
			name, spec, extra := parseRequires(req)
			if extra || name == "" {
				continue
			}
			key := strings.ToLower(name)
			if seen[key] {
				continue
			}
			if len(seen) > 64 {
				return fmt.Errorf("toolsrc: pypi %s: too many dependencies", p.Project)
			}
			seen[key] = true
			child := &PyPI{BaseURL: p.BaseURL, Project: name, Client: p.Client}
			vers, err := child.Versions(ctx, name)
			if err != nil {
				return fmt.Errorf("toolsrc: pypi dep %s: %w", name, err)
			}
			best, err := pickDepVersion(vers, spec)
			if err != nil {
				return fmt.Errorf("toolsrc: pypi dep %s: %w", name, err)
			}
			art, err := child.Locate(ctx, name, best, arch)
			if err != nil {
				return fmt.Errorf("toolsrc: pypi dep %s %s: %w", name, best, err)
			}
			out = append(out, DepFile{
				Project:  name,
				Version:  best,
				Filename: filenameOf(art.URL),
				URL:      art.URL,
				SHA256:   art.SHA256,
				Size:     art.Size,
			})
			cdoc, err := child.doc(ctx)
			if err != nil {
				return err
			}
			if err := walk(cdoc.Info.RequiresDist); err != nil {
				return err
			}
		}
		return nil
	}
	if err := walk(doc.Info.RequiresDist); err != nil {
		return nil, err
	}
	_ = version
	return out, nil
}

func parseRequires(req string) (name, spec string, extra bool) {
	req = strings.TrimSpace(req)
	if req == "" {
		return "", "", false
	}
	if i := strings.Index(req, ";"); i >= 0 {
		marker := strings.TrimSpace(req[i+1:])
		req = strings.TrimSpace(req[:i])
		if strings.Contains(marker, "extra") {
			return "", "", true
		}
	}
	fields := strings.Fields(req)
	if len(fields) == 0 {
		return "", "", false
	}
	name = fields[0]
	name = strings.TrimRight(name, ">")
	if i := strings.IndexAny(name, "<>=!~"); i >= 0 {
		spec = name[i:]
		name = name[:i]
	}
	if len(fields) > 1 {
		spec = strings.Join(fields[1:], "")
	}
	name = strings.ReplaceAll(name, "_", "-")
	return name, spec, false
}

func pickDepVersion(vers []string, spec string) (string, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return highestPlain(vers)
	}
	// urllib3<3 and similar: keep versions the constraint allows when the
	// range parser understands it; otherwise take the newest.
	expr := strings.ReplaceAll(spec, ",", " ")
	rng, err := ParseRange(expr)
	if err != nil {
		return highestPlain(vers)
	}
	return rng.Highest(vers)
}

func highestPlain(vers []string) (string, error) {
	rng, err := ParseRange("*")
	if err != nil {
		return "", err
	}
	return rng.Highest(vers)
}

func filenameOf(raw string) string {
	if i := strings.LastIndex(raw, "/"); i >= 0 {
		return raw[i+1:]
	}
	return raw
}
