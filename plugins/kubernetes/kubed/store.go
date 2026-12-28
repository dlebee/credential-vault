package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

const lastUsedSaveEvery = time.Minute

// clusterMeta is the public record of one stored cluster. Credentials stay
// in the kubeconfig file and never appear here.
type clusterMeta struct {
	Name     string `json:"name"`
	Where    string `json:"where"`
	Version  string `json:"version"`
	Group    string `json:"group"`
	Host     string `json:"host"`
	Server   string `json:"server"`
	SourceID string `json:"sourceId,omitempty"`
	// SignIn is the plugin that signs in for a cluster whose kubeconfig
	// has an exec entry, as that plugin claimed it. SignInExec is the
	// entry that plugin gave for kubectl in the vault's shell. A cluster
	// stored by a version that ran the command itself has neither until a
	// plugin claims it.
	SignIn     string      `json:"signIn,omitempty"`
	SignInExec *signInExec `json:"signInExec,omitempty"`
	// Insecure says the cluster's kubeconfig has insecure-skip-tls-verify:
	// its server's certificate is not checked. It is read from the stored
	// kubeconfig, never taken from the caller.
	Insecure bool `json:"insecure,omitempty"`
	// CertUnconfirmed is set when such a cluster is stored and cleared
	// once the person has approved its address in a prompt that said the
	// certificate is not checked. Until then kubed sends it nothing. A
	// cluster stored before this was recorded does not have it.
	CertUnconfirmed bool   `json:"certUnconfirmed,omitempty"`
	LastUsed        string `json:"lastUsed,omitempty"`
}

type store struct {
	mu        sync.Mutex
	dir       string
	now       func() time.Time
	meta      []clusterMeta
	lastUsed  map[string]time.Time
	lastSave  time.Time
	usedDirty bool
	home      *homeKube
}

func openStore(dir string, now func() time.Time) (*store, error) {
	if dir == "" {
		return nil, fmt.Errorf("state directory is empty")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "kube"), 0o700); err != nil {
		return nil, fmt.Errorf("state directory: %w", err)
	}
	if now == nil {
		now = time.Now
	}
	s := &store{dir: dir, now: now, lastUsed: map[string]time.Time{}}
	if err := s.load(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *store) load() error {
	path := filepath.Join(s.dir, "clusters.json")
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			s.meta = nil
			return nil
		}
		return fmt.Errorf("read clusters: %w", err)
	}
	var doc struct {
		Clusters []clusterMeta `json:"clusters"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return fmt.Errorf("clusters.json: %w", err)
	}
	s.meta = doc.Clusters
	for i, c := range s.meta {
		// A cluster stored before this was recorded gets it from its file.
		if raw, err := os.ReadFile(s.kubePath(c.Name)); err == nil {
			if k, err := parseStoredKubeconfig(raw, c.Name); err == nil {
				s.meta[i].Insecure = k.Insecure
			}
		}
		if c.LastUsed == "" {
			continue
		}
		if t, err := time.Parse(time.RFC3339, c.LastUsed); err == nil {
			s.lastUsed[c.Name] = t
		}
	}
	return nil
}

func (s *store) saveLocked() error {
	s.applyLastUsedLocked()
	doc := struct {
		Clusters []clusterMeta `json:"clusters"`
	}{Clusters: s.meta}
	if doc.Clusters == nil {
		doc.Clusters = []clusterMeta{}
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(s.dir, "clusters.json")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	s.lastSave = s.now()
	s.usedDirty = false
	return s.writeHomeKubeconfigLocked()
}

func (s *store) applyLastUsedLocked() {
	for i, c := range s.meta {
		if t, ok := s.lastUsed[c.Name]; ok {
			s.meta[i].LastUsed = t.UTC().Format(time.RFC3339)
		}
	}
}

func (s *store) list() []clusterMeta {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applyLastUsedLocked()
	out := make([]clusterMeta, len(s.meta))
	copy(out, s.meta)
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s *store) get(name string) (clusterMeta, kubeFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	meta, ok := s.findLocked(name)
	if !ok {
		return clusterMeta{}, kubeFile{}, fmt.Errorf("unknown cluster %s", name)
	}
	raw, err := os.ReadFile(s.kubePath(name))
	if err != nil {
		return clusterMeta{}, kubeFile{}, fmt.Errorf("cluster %s credentials: %w", name, err)
	}
	parsed, err := parseStoredKubeconfig(raw, name)
	if err != nil {
		return clusterMeta{}, kubeFile{}, fmt.Errorf("cluster %s kubeconfig: %w", name, err)
	}
	// Requests go only to the address the cluster was added with.
	if meta.Server != "" && parsed.Server != meta.Server {
		return clusterMeta{}, kubeFile{}, fmt.Errorf("cluster %s kubeconfig: %w", name, errImportAgain)
	}
	return meta, parsed, nil
}

func (s *store) put(meta clusterMeta, raw []byte) error {
	name, err := checkClusterName(meta.Name)
	if err != nil {
		return err
	}
	meta.Name = name
	// What is stored is one context written from the fields kubed read
	// and checked, not the file as it came.
	parsed, err := parseKubeconfig(raw)
	if err != nil {
		return err
	}
	// A sign-in command is stored only with the plugin that claimed it.
	if parsed.Exec == nil {
		meta.SignIn, meta.SignInExec = "", nil
	} else if meta.SignIn == "" {
		return fmt.Errorf("cluster %s: %w", meta.Name, errNoSignIn)
	}
	if err := checkCA(parsed); err != nil {
		return fmt.Errorf("cluster %s: %w", meta.Name, err)
	}
	if raw, err = renderKubeconfig(meta.Name, parsed); err != nil {
		return err
	}
	meta.Insecure = parsed.Insecure
	meta.CertUnconfirmed = parsed.Insecure
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.findLocked(meta.Name); exists {
		return fmt.Errorf("cluster %s is already in this vault", meta.Name)
	}
	path := s.kubePath(meta.Name)
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		return fmt.Errorf("write credentials: %w", err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return err
	}
	s.meta = append(s.meta, meta)
	return s.saveLocked()
}

// setSignIn records the plugin that claimed cluster name's sign-in, and
// the exec entry it gave for kubectl in the vault's shell. k is the
// cluster the provider was asked about: nothing is recorded when the
// cluster was removed or replaced since (another address, certificate
// authority or sign-in entry), the same test a fetched token has to pass
// to be kept.
func (s *store) setSignIn(name string, k kubeFile, plugin string, shell *signInExec) {
	if plugin == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.meta {
		if c.Name != name {
			continue
		}
		if c.SignIn == plugin && sameExec(c.SignInExec, shell) {
			return
		}
		raw, err := os.ReadFile(s.kubePath(name))
		if err != nil {
			return
		}
		now, err := parseStoredKubeconfig(raw, name)
		if err != nil || c.Server != "" && c.Server != now.Server || execKey(name, now) != execKey(name, k) {
			return
		}
		s.meta[i].SignIn, s.meta[i].SignInExec = plugin, shell
		_ = s.saveLocked()
		return
	}
}

func sameExec(a, b *signInExec) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.APIVersion == b.APIVersion && a.Command == b.Command && slices.Equal(a.Args, b.Args)
}

// errCertUnconfirmed is what a cluster answers while its kubeconfig turns
// the check of the server's certificate off and nobody has approved that.
var errCertUnconfirmed = errors.New("this cluster's kubeconfig turns the check of its server's certificate off, and that was not approved: remove it and add it again")

// confirm records that the person approved names in a prompt that said
// their server's certificate is not checked. It returns the names it
// changed.
func (s *store) confirm(names []string) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	changed := []string{}
	for i, c := range s.meta {
		if want[c.Name] && c.CertUnconfirmed {
			s.meta[i].CertUnconfirmed = false
			changed = append(changed, c.Name)
		}
	}
	if len(changed) == 0 {
		return changed, nil
	}
	return changed, s.saveLocked()
}

func (s *store) remove(names []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	drop := map[string]bool{}
	for _, n := range names {
		drop[n] = true
		_ = os.Remove(s.kubePath(n))
		delete(s.lastUsed, n)
	}
	kept := s.meta[:0]
	for _, c := range s.meta {
		if !drop[c.Name] {
			kept = append(kept, c)
		}
	}
	s.meta = kept
	return s.saveLocked()
}

func (s *store) touch(name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	found := false
	for _, c := range s.meta {
		if c.Name == name {
			found = true
			break
		}
	}
	if !found {
		return
	}
	s.lastUsed[name] = now
	s.usedDirty = true
	if s.lastSave.IsZero() || now.Sub(s.lastSave) >= lastUsedSaveEvery {
		_ = s.saveLocked()
	}
}

// flush writes LastUsed values that have not been saved yet.
func (s *store) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.usedDirty {
		return nil
	}
	return s.saveLocked()
}

func (s *store) findLocked(name string) (clusterMeta, bool) {
	for _, c := range s.meta {
		if c.Name == name {
			return c, true
		}
	}
	return clusterMeta{}, false
}

func (s *store) kubePath(name string) string {
	safe, err := checkClusterName(name)
	if err != nil {
		safe = sanitizeClusterName(name)
	}
	return filepath.Join(s.dir, "kube", safe+".kubeconfig")
}

func (s *store) names() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, c := range s.meta {
		out[c.Name] = true
	}
	return out
}

// unclaimed reports whether a stored cluster signs in with a command that
// no plugin has claimed yet.
func (s *store) unclaimed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.meta {
		if c.SignIn != "" {
			continue
		}
		raw, err := os.ReadFile(s.kubePath(c.Name))
		if err != nil {
			continue
		}
		if k, err := parseStoredKubeconfig(raw, c.Name); err == nil && k.Exec != nil {
			return true
		}
	}
	return false
}

func (s *store) sourceIDs() map[string]bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]bool{}
	for _, c := range s.meta {
		if c.SourceID != "" {
			out[c.SourceID] = true
		}
	}
	return out
}

func (s *store) uniqueName(base string) (string, error) {
	name, err := checkClusterName(base)
	if err != nil {
		return "", err
	}
	have := s.names()
	if !have[name] {
		return name, nil
	}
	for i := 2; i < 1000; i++ {
		cand := fmt.Sprintf("%s-%d", name, i)
		if len(cand) > 63 {
			cand = cand[:63]
		}
		if !have[cand] {
			return cand, nil
		}
	}
	return "", fmt.Errorf("could not allocate a unique name for %s", name)
}

func (s *store) tempDir(prefix string) (string, error) {
	dir, err := os.MkdirTemp(s.dir, prefix)
	if err != nil {
		return "", fmt.Errorf("temp dir: %w", err)
	}
	return dir, nil
}

func checkClusterName(name string) (string, error) {
	safe := sanitizeClusterName(name)
	if strings.TrimSpace(name) == "" || safe == "" {
		return "", fmt.Errorf("cluster name is empty")
	}
	if onlyDots(safe) {
		return "", errDotName
	}
	return safe, nil
}

// errDotName refuses a cluster name made only of dots. The name is the
// first part of the cluster's path on the channel, and "." or ".." there
// is read by a client as a step in the path, not as a name.
var errDotName = errors.New("a cluster name cannot be only dots: give it another name")

func onlyDots(name string) bool {
	return name != "" && strings.Trim(name, ".") == ""
}
