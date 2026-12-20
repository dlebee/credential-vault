//go:build fakes

package toolsrc

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strings"
)

// PyDist is one file in a fake PyPI project.
type PyDist struct {
	// Version is the release version.
	Version string
	// Filename is the distribution file name.
	Filename string
	// Body is the file bytes.
	Body []byte
	// Sum is the sha256 digest published in the JSON. Empty publishes the
	// SHA-256 of Body. A different digest is the wrong-checksum case.
	Sum string
	// NoDigest omits digests.sha256. That is the missing-checksum case.
	NoDigest bool
	// Yanked marks the file yanked. A version whose files are all yanked is
	// left out of the version list.
	Yanked bool
	// Type is "bdist_wheel" or "sdist". Empty infers a wheel from a .whl name
	// and an sdist otherwise.
	Type string
}

// NewPyPI serves GET /pypi/{project}/json and /packages/{filename}.
func NewPyPI(project string, dists []PyDist) (*httptest.Server, error) {
	if project == "" || strings.Contains(project, "/") {
		return nil, fmt.Errorf("fakes: bad pypi project %q", project)
	}
	if len(dists) == 0 {
		return nil, fmt.Errorf("fakes: pypi catalog is empty")
	}
	cat := &pyCat{project: project, files: map[string][]byte{}}
	byVer := map[string][]pyFile{}
	var order []string
	for _, d := range dists {
		if strings.TrimSpace(d.Version) == "" {
			return nil, fmt.Errorf("fakes: pypi: empty version")
		}
		if d.Filename == "" || strings.Contains(d.Filename, "/") {
			return nil, fmt.Errorf("fakes: pypi %s: bad filename %q", d.Version, d.Filename)
		}
		if _, ok := cat.files[d.Filename]; ok {
			return nil, fmt.Errorf("fakes: pypi: filename %s listed twice", d.Filename)
		}
		body := append([]byte(nil), d.Body...)
		cat.files[d.Filename] = body
		kind := d.Type
		if kind == "" {
			if strings.HasSuffix(d.Filename, ".whl") {
				kind = "bdist_wheel"
			} else {
				kind = "sdist"
			}
		}
		sum := d.Sum
		if sum == "" && !d.NoDigest {
			digest := sha256.Sum256(body)
			sum = hex.EncodeToString(digest[:])
		}
		if _, ok := byVer[d.Version]; !ok {
			order = append(order, d.Version)
		}
		byVer[d.Version] = append(byVer[d.Version], pyFile{
			name: d.Filename, size: int64(len(body)), yanked: d.Yanked, kind: kind, sum: sum, noDigest: d.NoDigest,
		})
	}
	cat.order = order
	cat.byVer = byVer
	var srv *httptest.Server
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cat.serve(srv, w, r)
	}))
	srv.Start()
	return srv, nil
}

type pyFile struct {
	name     string
	size     int64
	yanked   bool
	kind     string
	sum      string
	noDigest bool
}

type pyCat struct {
	project string
	order   []string
	byVer   map[string][]pyFile
	files   map[string][]byte
}

func (c *pyCat) serve(srv *httptest.Server, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean(r.URL.Path)
	jsonPath := "/pypi/" + c.project + "/json"
	if p == jsonPath {
		c.serveJSON(srv, w)
		return
	}
	name, ok := strings.CutPrefix(p, "/packages/")
	if !ok || name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	body, ok := c.files[name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}

func (c *pyCat) serveJSON(srv *httptest.Server, w http.ResponseWriter) {
	type digests struct {
		SHA256 string `json:"sha256,omitempty"`
	}
	type file struct {
		Filename    string  `json:"filename"`
		URL         string  `json:"url"`
		Size        int64   `json:"size"`
		Yanked      bool    `json:"yanked"`
		PackageType string  `json:"packagetype"`
		Digests     digests `json:"digests"`
	}
	releases := map[string][]file{}
	for _, ver := range c.order {
		for _, f := range c.byVer[ver] {
			item := file{
				Filename:    f.name,
				URL:         srv.URL + "/packages/" + url.PathEscape(f.name),
				Size:        f.size,
				Yanked:      f.yanked,
				PackageType: f.kind,
			}
			if !f.noDigest {
				item.Digests.SHA256 = f.sum
			}
			releases[ver] = append(releases[ver], item)
		}
	}
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(map[string]any{"releases": releases}); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
