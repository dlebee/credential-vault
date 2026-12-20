//go:build fakes

// Package releases is a fake GitHub releases API for tests of core/ports/releases.
//
// The server is https on two hosts: the API, and a second host that asset
// downloads can redirect to. Every Go file that serves releases is built only
// with the fakes tag.
package releases

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"

	port "github.com/dlebee/credential-vault/core/ports/releases"
)

// Config is a fake GitHub releases API for one or more repositories.
type Config struct {
	// Repos are the repositories this server answers for.
	Repos []RepoConfig
	// PageSize splits each release list and sends a Link rel=next header.
	// Zero returns every release on one page. The client's per_page is ignored,
	// so a test can force a second page without publishing a hundred releases.
	PageSize int
}

// Alias is a previous owner and name that redirects to a repository.
type Alias struct {
	// Owner is the previous GitHub user or organization.
	Owner string
	// Name is the previous repository name.
	Name string
}

// RepoConfig is one repository, with the numeric id the API reports.
type RepoConfig struct {
	// Owner is the GitHub user or organization.
	Owner string
	// Name is the repository name.
	Name string
	// ID is the repository id returned by GET /repos/{owner}/{name}.
	ID int64
	// Aliases redirect to this repository and keep its id. That is a rename
	// whose id did not change. A different id at the old name is a separate
	// RepoConfig, which is the replacement-repository case.
	Aliases  []Alias
	Releases []ReleaseConfig
}

// ReleaseConfig is one tag. Assets are listed in order. SHA256SUMS is added
// at the end unless the release already has that file or NoSums is set.
type ReleaseConfig struct {
	// Tag is the git tag, including a folder prefix when the plugin has one.
	Tag string
	// Draft is reported as draft and is skipped by the port.
	Draft bool
	// Prerelease is GitHub's prerelease flag. The port still orders the tag by semver.
	Prerelease bool
	// Immutable is GitHub's immutable-release flag.
	Immutable bool
	// NoSums does not generate SHA256SUMS.
	NoSums bool
	Assets []AssetConfig
}

// AssetConfig is one file attached to a release.
type AssetConfig struct {
	// Name is the asset file name.
	Name string
	// Body is the file bytes.
	Body []byte
	// Sum is the token written into SHA256SUMS. Empty means the SHA-256 of Body.
	// A different token is a wrong checksum. port.PlaceholderDigest is written
	// through unchanged.
	Sum string
	// OmitFromSums leaves the file out of SHA256SUMS.
	OmitFromSums bool
	// State is the GitHub asset state. Empty and "uploaded" are downloadable.
	// Any other state is listed in the JSON and is not downloadable.
	State string
	// DownloadURL replaces browser_download_url. The client fetches that URL
	// and does not use this server's download path.
	DownloadURL string
	// Redirect serves the bytes from the second host.
	Redirect bool
	// Location forces the download path to respond with this Location.
	// An http URL is how a test checks that redirects stay on https.
	Location string
	// Loop redirects the download path to itself.
	Loop bool
}

// Server is the fake. Close stops both hosts.
type Server struct {
	api  *httptest.Server
	cdn  *httptest.Server
	cat  *catalog
	mu   sync.Mutex
	hits []string
}

// New serves the releases API. The catalog is fixed before the servers start;
// handlers only read it.
func New(cfg Config) (*Server, error) {
	cat, err := build(cfg)
	if err != nil {
		return nil, err
	}
	s := &Server{cat: cat}
	handler := http.HandlerFunc(s.serve)
	s.api = httptest.NewUnstartedServer(handler)
	s.cdn = httptest.NewUnstartedServer(handler)
	s.api.StartTLS()
	s.cdn.StartTLS()
	return s, nil
}

// URL is the API root, suitable as GitHub.BaseURL.
func (s *Server) URL() string {
	if s == nil || s.api == nil {
		return ""
	}
	return s.api.URL
}

// CDNURL is the second host asset downloads can redirect to.
func (s *Server) CDNURL() string {
	if s == nil || s.cdn == nil {
		return ""
	}
	return s.cdn.URL
}

// Close stops both hosts.
func (s *Server) Close() {
	if s == nil {
		return
	}
	if s.api != nil {
		s.api.Close()
	}
	if s.cdn != nil {
		s.cdn.Close()
	}
}

// Client trusts both hosts. Pass it as GitHub.Client.
func (s *Server) Client() *http.Client {
	pool := x509.NewCertPool()
	if s != nil && s.api != nil && s.api.Certificate() != nil {
		pool.AddCert(s.api.Certificate())
	}
	if s != nil && s.cdn != nil && s.cdn.Certificate() != nil {
		pool.AddCert(s.cdn.Certificate())
	}
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
			// httptest serves HTTP/1.1. Leaving HTTP/2 enabled makes the
			// client negotiate it and fail the handshake against this server.
			TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
		},
	}
}

// Seen reports how many recorded requests contain substr.
// It is safe to call while requests are in flight.
func (s *Server) Seen(substr string) int {
	if s == nil {
		return 0
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, h := range s.hits {
		if strings.Contains(h, substr) {
			n++
		}
	}
	return n
}

func (s *Server) record(r *http.Request) {
	s.mu.Lock()
	s.hits = append(s.hits, r.Host+" "+r.URL.RequestURI())
	s.mu.Unlock()
}

type catalog struct {
	page  int
	repos map[string]*repo
	alias map[string]string
}

type repo struct {
	owner string
	name  string
	id    int64
	rels  []release
}

type release struct {
	tag       string
	draft     bool
	pre       bool
	immutable bool
	assets    []asset
}

type asset struct {
	name     string
	body     []byte
	state    string
	url      string
	redirect bool
	location string
	loop     bool
}

func build(cfg Config) (*catalog, error) {
	if len(cfg.Repos) == 0 {
		return nil, fmt.Errorf("fakes: github catalog is empty")
	}
	if cfg.PageSize < 0 {
		return nil, fmt.Errorf("fakes: page size %d is invalid", cfg.PageSize)
	}
	cat := &catalog{
		page:  cfg.PageSize,
		repos: map[string]*repo{},
		alias: map[string]string{},
	}
	ids := map[int64]string{}
	for _, spec := range cfg.Repos {
		if err := validGHName(spec.Owner, spec.Name); err != nil {
			return nil, err
		}
		if spec.ID <= 0 {
			return nil, fmt.Errorf("fakes: %s/%s: repository id %d is invalid", spec.Owner, spec.Name, spec.ID)
		}
		key := spec.Owner + "/" + spec.Name
		if _, ok := cat.repos[key]; ok {
			return nil, fmt.Errorf("fakes: repository %s listed twice", key)
		}
		if prev, ok := ids[spec.ID]; ok {
			return nil, fmt.Errorf("fakes: repository id %d used by %s and %s", spec.ID, prev, key)
		}
		ids[spec.ID] = key
		rels, err := buildReleases(key, spec.Releases)
		if err != nil {
			return nil, err
		}
		cat.repos[key] = &repo{owner: spec.Owner, name: spec.Name, id: spec.ID, rels: rels}
	}
	for _, spec := range cfg.Repos {
		canon := spec.Owner + "/" + spec.Name
		for _, a := range spec.Aliases {
			if err := validGHName(a.Owner, a.Name); err != nil {
				return nil, fmt.Errorf("fakes: alias of %s: %w", canon, err)
			}
			key := a.Owner + "/" + a.Name
			if key == canon {
				return nil, fmt.Errorf("fakes: %s aliases itself", key)
			}
			if _, ok := cat.repos[key]; ok {
				return nil, fmt.Errorf("fakes: alias %s is also a repository", key)
			}
			if prev, ok := cat.alias[key]; ok {
				return nil, fmt.Errorf("fakes: alias %s points at %s and %s", key, prev, canon)
			}
			cat.alias[key] = canon
		}
	}
	return cat, nil
}

func validGHName(owner, name string) error {
	if owner == "" || name == "" || strings.Contains(owner, "/") || strings.Contains(name, "/") ||
		strings.ContainsAny(owner, " \t") || strings.ContainsAny(name, " \t") {
		return fmt.Errorf("fakes: bad github repository %s/%s", owner, name)
	}
	return nil
}

func buildReleases(repoKey string, specs []ReleaseConfig) ([]release, error) {
	if len(specs) == 0 {
		return nil, fmt.Errorf("fakes: %s has no releases", repoKey)
	}
	seen := map[string]bool{}
	var out []release
	for _, spec := range specs {
		if err := validTag(spec.Tag); err != nil {
			return nil, fmt.Errorf("fakes: %s: %w", repoKey, err)
		}
		if seen[spec.Tag] {
			return nil, fmt.Errorf("fakes: %s: tag %s listed twice", repoKey, spec.Tag)
		}
		seen[spec.Tag] = true
		assets, err := buildAssets(repoKey, spec)
		if err != nil {
			return nil, err
		}
		out = append(out, release{
			tag:       spec.Tag,
			draft:     spec.Draft,
			pre:       spec.Prerelease,
			immutable: spec.Immutable,
			assets:    assets,
		})
	}
	return out, nil
}

func validTag(tag string) error {
	if tag == "" || len(tag) > 512 || strings.ContainsAny(tag, `?#\`) {
		return fmt.Errorf("bad tag %q", tag)
	}
	for _, seg := range strings.Split(tag, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return fmt.Errorf("bad tag %q", tag)
		}
	}
	return nil
}

func buildAssets(repoKey string, spec ReleaseConfig) ([]asset, error) {
	if len(spec.Assets) == 0 {
		return nil, fmt.Errorf("fakes: %s %s has no assets", repoKey, spec.Tag)
	}
	var (
		assets  []asset
		sums    strings.Builder
		lines   int
		hasSums bool
	)
	seen := map[string]bool{}
	for _, specA := range spec.Assets {
		if err := validAssetName(specA.Name); err != nil {
			return nil, fmt.Errorf("fakes: %s %s: %w", repoKey, spec.Tag, err)
		}
		if seen[specA.Name] {
			return nil, fmt.Errorf("fakes: %s %s: asset %s listed twice", repoKey, spec.Tag, specA.Name)
		}
		seen[specA.Name] = true
		body := append([]byte(nil), specA.Body...)
		finished := specA.State == "" || specA.State == "uploaded"
		assets = append(assets, asset{
			name:     specA.Name,
			body:     body,
			state:    specA.State,
			url:      specA.DownloadURL,
			redirect: specA.Redirect,
			location: specA.Location,
			loop:     specA.Loop,
		})
		if specA.Name == port.SumsName {
			hasSums = true
		}
		if !finished || specA.OmitFromSums || specA.Name == port.SumsName {
			continue
		}
		token := specA.Sum
		if token == "" {
			sum := sha256.Sum256(body)
			token = hex.EncodeToString(sum[:])
		}
		fmt.Fprintf(&sums, "%s  %s\n", token, specA.Name)
		lines++
	}
	if !spec.NoSums && !hasSums {
		if lines == 0 {
			return nil, fmt.Errorf("fakes: %s %s: no files to checksum", repoKey, spec.Tag)
		}
		body := []byte(sums.String())
		assets = append(assets, asset{name: port.SumsName, body: body})
	}
	return assets, nil
}

func validAssetName(name string) error {
	if name == "" || len(name) > 255 || strings.Contains(name, "/") || name == "." || name == ".." {
		return fmt.Errorf("bad asset name %q", name)
	}
	for _, c := range name {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case c == '.' || c == '_' || c == '+' || c == '-':
		default:
			return fmt.Errorf("bad asset name %q", name)
		}
	}
	return nil
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	s.record(r)
	if r.Method != http.MethodGet {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	cleaned := path.Clean(r.URL.Path)
	if !strings.HasPrefix(cleaned, "/repos/") {
		http.NotFound(w, r)
		return
	}
	owner, name, rest, ok := splitRepoPath(cleaned)
	if !ok {
		http.NotFound(w, r)
		return
	}
	key := owner + "/" + name
	if canon, isAlias := s.cat.alias[key]; isAlias {
		s.redirectAlias(w, r, canon, strings.TrimPrefix(cleaned, "/repos/"+owner+"/"+name))
		return
	}
	rp, ok := s.cat.repos[key]
	if !ok {
		http.NotFound(w, r)
		return
	}
	switch {
	case rest == "":
		writeJSON(w, map[string]any{
			"id":        rp.id,
			"name":      rp.name,
			"full_name": rp.owner + "/" + rp.name,
		})
	case rest == "releases":
		s.serveList(w, r, rp)
	case rest == "releases/latest":
		http.NotFound(w, r)
	case strings.HasPrefix(rest, "releases/download/"):
		s.serveDownload(w, r, rp, strings.TrimPrefix(rest, "releases/download/"))
	default:
		http.NotFound(w, r)
	}
}

func splitRepoPath(cleaned string) (owner, name, rest string, ok bool) {
	parts := strings.Split(strings.TrimPrefix(cleaned, "/"), "/")
	if len(parts) < 3 || parts[0] != "repos" || parts[1] == "" || parts[2] == "" {
		return "", "", "", false
	}
	return parts[1], parts[2], strings.Join(parts[3:], "/"), true
}

func (s *Server) redirectAlias(w http.ResponseWriter, r *http.Request, canon, suffix string) {
	owner, name, ok := strings.Cut(canon, "/")
	if !ok {
		http.Error(w, "alias", http.StatusInternalServerError)
		return
	}
	loc := s.api.URL + "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + suffix
	if r.URL.RawQuery != "" {
		loc += "?" + r.URL.RawQuery
	}
	http.Redirect(w, r, loc, http.StatusMovedPermanently)
}

func (s *Server) serveList(w http.ResponseWriter, r *http.Request, rp *repo) {
	rels := rp.rels
	if s.cat.page > 0 {
		page := 1
		if raw := r.URL.Query().Get("page"); raw != "" {
			n, err := strconv.Atoi(raw)
			if err != nil || n < 1 {
				http.Error(w, "bad page", http.StatusBadRequest)
				return
			}
			page = n
		}
		start := (page - 1) * s.cat.page
		if start > len(rels) {
			start = len(rels)
		}
		end := start + s.cat.page
		if end > len(rels) {
			end = len(rels)
		}
		rels = rels[start:end]
		if end < len(rp.rels) {
			next := s.api.URL + r.URL.Path + "?page=" + strconv.Itoa(page+1)
			w.Header().Set("Link", "<"+next+`>; rel="next"`)
		}
	}
	out := make([]relJSON, 0, len(rels))
	for _, rel := range rels {
		item := relJSON{
			TagName:    rel.tag,
			Draft:      rel.draft,
			Prerelease: rel.pre,
			Immutable:  rel.immutable,
			Assets:     make([]assetJSON, 0, len(rel.assets)),
		}
		for _, a := range rel.assets {
			dl := a.url
			if dl == "" {
				dl = s.downloadURL(rp.owner, rp.name, rel.tag, a.name)
			}
			item.Assets = append(item.Assets, assetJSON{
				Name:               a.name,
				Size:               int64(len(a.body)),
				State:              a.state,
				BrowserDownloadURL: dl,
			})
		}
		out = append(out, item)
	}
	writeJSON(w, out)
}

type relJSON struct {
	TagName    string      `json:"tag_name"`
	Draft      bool        `json:"draft"`
	Prerelease bool        `json:"prerelease"`
	Immutable  bool        `json:"immutable"`
	Assets     []assetJSON `json:"assets"`
}

type assetJSON struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	State              string `json:"state,omitempty"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

func (s *Server) serveDownload(w http.ResponseWriter, r *http.Request, rp *repo, rest string) {
	a, ok := rp.find(rest)
	if !ok {
		http.NotFound(w, r)
		return
	}
	if s.onAPI(r) {
		switch {
		case a.loop:
			http.Redirect(w, r, s.api.URL+r.URL.RequestURI(), http.StatusFound)
			return
		case a.location != "":
			http.Redirect(w, r, a.location, http.StatusFound)
			return
		case a.redirect:
			http.Redirect(w, r, s.cdn.URL+r.URL.RequestURI(), http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.Itoa(len(a.body)))
	_, _ = w.Write(a.body)
}

func (rp *repo) find(rest string) (asset, bool) {
	var (
		found    asset
		foundTag string
		ok       bool
	)
	for _, rel := range rp.rels {
		prefix := rel.tag + "/"
		if !strings.HasPrefix(rest, prefix) {
			continue
		}
		name := strings.TrimPrefix(rest, prefix)
		if name == "" || strings.Contains(name, "/") {
			continue
		}
		if len(rel.tag) < len(foundTag) {
			continue
		}
		for _, a := range rel.assets {
			if a.name != name {
				continue
			}
			if a.state != "" && a.state != "uploaded" {
				continue
			}
			found = a
			foundTag = rel.tag
			ok = true
		}
	}
	return found, ok
}

func (s *Server) onAPI(r *http.Request) bool {
	u, err := url.Parse(s.api.URL)
	if err != nil {
		return false
	}
	return strings.EqualFold(r.Host, u.Host)
}

func (s *Server) downloadURL(owner, name, tag, file string) string {
	var b strings.Builder
	b.WriteString(s.api.URL)
	b.WriteString("/repos/")
	b.WriteString(url.PathEscape(owner))
	b.WriteString("/")
	b.WriteString(url.PathEscape(name))
	b.WriteString("/releases/download/")
	for i, seg := range strings.Split(tag, "/") {
		if i > 0 {
			b.WriteByte('/')
		}
		b.WriteString(url.PathEscape(seg))
	}
	b.WriteByte('/')
	b.WriteString(url.PathEscape(file))
	return b.String()
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
	}
}
