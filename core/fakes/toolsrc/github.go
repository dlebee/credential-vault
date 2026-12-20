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

// GitAsset is one file attached to a fake GitHub release.
type GitAsset struct {
	// Name is the asset file name.
	Name string
	// Body is the file bytes.
	Body []byte
	// Sum is the digest written into the checksums file. Empty means the
	// SHA-256 of Body. A different digest is the wrong-checksum case.
	Sum string
	// OmitSum leaves this asset out of the checksums file.
	OmitSum bool
}

// GitRelease is one tag on the fake repository.
type GitRelease struct {
	// Tag is the release tag, usually v1.2.3.
	Tag string
	// Draft releases are listed with draft: true. The resolver skips them.
	Draft bool
	// Assets are the release files, not including the checksums file.
	Assets []GitAsset
	// SumsName is the checksums asset name. Empty means SHA256SUMS.
	SumsName string
	// NoSums omits the checksums asset. That is the missing-checksum case.
	NoSums bool
}

// GitHubConfig is a fake GitHub releases API for one repository.
type GitHubConfig struct {
	Owner    string
	Repo     string
	Releases []GitRelease
	// PageSize splits the release list and sends a Link rel=next header.
	// Zero returns every release on one page.
	PageSize int
}

// NewGitHub serves GET /repos/{owner}/{repo}/releases and
// /repos/{owner}/{repo}/releases/download/{tag}/{name}.
func NewGitHub(cfg GitHubConfig) (*httptest.Server, error) {
	if cfg.Owner == "" || cfg.Repo == "" || strings.Contains(cfg.Owner, "/") || strings.Contains(cfg.Repo, "/") {
		return nil, fmt.Errorf("fakes: bad github repository %s/%s", cfg.Owner, cfg.Repo)
	}
	if len(cfg.Releases) == 0 {
		return nil, fmt.Errorf("fakes: github catalog is empty")
	}
	cat := &gitCat{owner: cfg.Owner, repo: cfg.Repo, pageSize: cfg.PageSize, files: map[string][]byte{}}
	for _, rel := range cfg.Releases {
		if strings.TrimSpace(rel.Tag) == "" || strings.Contains(rel.Tag, "/") {
			return nil, fmt.Errorf("fakes: github: bad tag %q", rel.Tag)
		}
		var assets []gitAsset
		var sums strings.Builder
		for _, a := range rel.Assets {
			if a.Name == "" || strings.Contains(a.Name, "/") {
				return nil, fmt.Errorf("fakes: github %s: bad asset name %q", rel.Tag, a.Name)
			}
			body := append([]byte(nil), a.Body...)
			sum := a.Sum
			if sum == "" {
				digest := sha256.Sum256(body)
				sum = hex.EncodeToString(digest[:])
			}
			key := rel.Tag + "/" + a.Name
			if _, ok := cat.files[key]; ok {
				return nil, fmt.Errorf("fakes: github %s: asset %s listed twice", rel.Tag, a.Name)
			}
			cat.files[key] = body
			assets = append(assets, gitAsset{name: a.Name, size: int64(len(body))})
			if !a.OmitSum {
				fmt.Fprintf(&sums, "%s  %s\n", sum, a.Name)
			}
		}
		if !rel.NoSums {
			name := rel.SumsName
			if name == "" {
				name = "SHA256SUMS"
			}
			if strings.Contains(name, "/") {
				return nil, fmt.Errorf("fakes: github %s: bad checksum name %q", rel.Tag, name)
			}
			body := []byte(sums.String())
			key := rel.Tag + "/" + name
			if _, ok := cat.files[key]; ok {
				return nil, fmt.Errorf("fakes: github %s: asset %s listed twice", rel.Tag, name)
			}
			cat.files[key] = body
			assets = append(assets, gitAsset{name: name, size: int64(len(body))})
		}
		cat.rels = append(cat.rels, gitRel{tag: rel.Tag, draft: rel.Draft, assets: assets})
	}
	var srv *httptest.Server
	srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cat.serve(srv, w, r)
	}))
	srv.Start()
	return srv, nil
}

type gitAsset struct {
	name string
	size int64
}

type gitRel struct {
	tag    string
	draft  bool
	assets []gitAsset
}

type gitCat struct {
	owner    string
	repo     string
	pageSize int
	rels     []gitRel
	files    map[string][]byte
}

func (c *gitCat) serve(srv *httptest.Server, w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	p := path.Clean(r.URL.Path)
	list := "/repos/" + c.owner + "/" + c.repo + "/releases"
	dl := list + "/download/"
	if p == list {
		c.serveList(srv, w, r, dl)
		return
	}
	rest, ok := strings.CutPrefix(p, dl)
	if !ok {
		http.NotFound(w, r)
		return
	}
	tag, name, ok := strings.Cut(rest, "/")
	if !ok || tag == "" || name == "" || strings.Contains(name, "/") {
		http.NotFound(w, r)
		return
	}
	body, ok := c.files[tag+"/"+name]
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	_, _ = w.Write(body)
}

func (c *gitCat) serveList(srv *httptest.Server, w http.ResponseWriter, r *http.Request, dl string) {
	rels := c.rels
	if c.pageSize > 0 {
		page := 1
		if raw := r.URL.Query().Get("page"); raw != "" {
			fmt.Sscanf(raw, "%d", &page)
		}
		if page < 1 {
			page = 1
		}
		start := (page - 1) * c.pageSize
		if start >= len(rels) {
			rels = nil
		} else {
			end := start + c.pageSize
			if end > len(c.rels) {
				end = len(c.rels)
			}
			rels = c.rels[start:end]
			if end < len(c.rels) {
				next := srv.URL + r.URL.Path + "?page=" + fmt.Sprint(page+1)
				w.Header().Set("Link", "<"+next+`>; rel="next"`)
			}
		}
	}
	type asset struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	}
	type rel struct {
		TagName string  `json:"tag_name"`
		Draft   bool    `json:"draft"`
		Assets  []asset `json:"assets"`
	}
	out := make([]rel, 0, len(rels))
	for _, g := range rels {
		item := rel{TagName: g.tag, Draft: g.draft}
		for _, a := range g.assets {
			item.Assets = append(item.Assets, asset{
				Name:               a.name,
				BrowserDownloadURL: srv.URL + dl + url.PathEscape(g.tag) + "/" + url.PathEscape(a.name),
				Size:               a.size,
			})
		}
		out = append(out, item)
	}
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	if err := enc.Encode(out); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
