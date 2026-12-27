package agent

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"sync"
	"time"
)

// Tools and runtime layers stay on the vault's disk between unlocks, and
// every daemon in the vault can write there. So that a changed tool does
// not outlive the unlock it was changed in, the agent records what it
// unpacked (a manifest: every file's path, mode, size and SHA-256, every
// folder, every symlink's target) and reads the files again before it
// tells the host a tool or layer is "present".
//
// The manifest is on the same disk. What makes it worth anything is its
// digest: the agent returns it when it installs, and the host, which is
// not on that disk, sends it back with "have". A manifest that was
// rewritten along with the files then no longer matches.

// treeEntry is one file, folder or symlink of an installed tree.
type treeEntry struct {
	// Path is relative to the tree's base, with forward slashes.
	Path string `json:"p"`
	// Kind is "f" (file), "d" (folder) or "l" (symlink).
	Kind string `json:"k"`
	// Mode is the permission, setuid, setgid and sticky bits (not for a
	// symlink).
	Mode uint32 `json:"m,omitempty"`
	Size int64  `json:"s,omitempty"`
	// Sum is the file's SHA-256 in hex.
	Sum string `json:"h,omitempty"`
	// Link is the symlink's target.
	Link string `json:"t,omitempty"`
}

func unixMode(m fs.FileMode) uint32 {
	bits := uint32(m.Perm())
	if m&fs.ModeSetuid != 0 {
		bits |= 0o4000
	}
	if m&fs.ModeSetgid != 0 {
		bits |= 0o2000
	}
	if m&fs.ModeSticky != 0 {
		bits |= 0o1000
	}
	return bits
}

// errTreeChanged means an installed tree is not what its manifest says.
var errTreeChanged = errors.New("installed files changed")

// scanTree lists what is under base for the given roots (paths relative
// to base; one that does not exist is skipped), sorted by path. Files are
// not read. other holds what is neither file, folder nor symlink.
func scanTree(base string, roots []string) (entries []treeEntry, other []string, err error) {
	for _, root := range roots {
		start := filepath.Join(base, root)
		if _, err := os.Lstat(start); err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, nil, err
		}
		err := filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(base, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			info, err := d.Info()
			if err != nil {
				return err
			}
			switch {
			case info.Mode().IsRegular():
				entries = append(entries, treeEntry{Path: rel, Kind: "f", Mode: unixMode(info.Mode()), Size: info.Size()})
			case info.IsDir():
				entries = append(entries, treeEntry{Path: rel, Kind: "d", Mode: unixMode(info.Mode())})
			case info.Mode()&fs.ModeSymlink != 0:
				target, err := os.Readlink(path)
				if err != nil {
					return err
				}
				entries = append(entries, treeEntry{Path: rel, Kind: "l", Link: target})
			default:
				other = append(other, rel)
			}
			return nil
		})
		if err != nil {
			return nil, nil, err
		}
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	return entries, other, nil
}

// hashWorkers is how many files are read at once: one per CPU, at most 8.
func hashWorkers() int {
	return max(1, min(runtime.NumCPU(), 8))
}

// hashFiles fills in Sum for every file entry, reading up to workers
// files at once. A file that is no longer a plain file of the listed size
// is errTreeChanged.
func hashFiles(base string, entries []treeEntry, workers int) error {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
	)
	jobs := make(chan int)
	for w := 0; w < max(1, workers); w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			buf := make([]byte, 256<<10)
			h := sha256.New()
			for i := range jobs {
				sum, err := hashFile(filepath.Join(base, filepath.FromSlash(entries[i].Path)), entries[i].Size, h, buf)
				if err != nil {
					mu.Lock()
					if first == nil {
						first = err
					}
					mu.Unlock()
					continue
				}
				entries[i].Sum = sum
			}
		}()
	}
	for i := range entries {
		if entries[i].Kind == "f" {
			jobs <- i
		}
	}
	close(jobs)
	wg.Wait()
	return first
}

type hasher interface {
	io.Writer
	Sum([]byte) []byte
	Reset()
}

func hashFile(path string, size int64, h hasher, buf []byte) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|openNoFollow, 0)
	if err != nil {
		return "", fmt.Errorf("%w: %s", errTreeChanged, filepath.Base(path))
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() != size {
		return "", fmt.Errorf("%w: %s", errTreeChanged, filepath.Base(path))
	}
	h.Reset()
	n, err := io.CopyBuffer(h, io.LimitReader(f, size+1), buf)
	if err != nil || n != size {
		return "", fmt.Errorf("%w: %s", errTreeChanged, filepath.Base(path))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// buildManifest records the tree as it is now: one JSON object per line,
// sorted by path. The same tree always gives the same bytes.
func buildManifest(base string, roots []string) ([]byte, error) {
	entries, other, err := scanTree(base, roots)
	if err != nil {
		return nil, err
	}
	if len(other) > 0 {
		return nil, fmt.Errorf("unexpected kind of file: %s", other[0])
	}
	if err := hashFiles(base, entries, hashWorkers()); err != nil {
		return nil, err
	}
	var out bytes.Buffer
	enc := json.NewEncoder(&out)
	for _, e := range entries {
		if err := enc.Encode(e); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), nil
}

func manifestDigest(manifest []byte) string {
	sum := sha256.Sum256(manifest)
	return hex.EncodeToString(sum[:])
}

func parseManifest(manifest []byte) (map[string]treeEntry, error) {
	want := map[string]treeEntry{}
	sc := bufio.NewScanner(bytes.NewReader(manifest))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var e treeEntry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil || e.Path == "" {
			return nil, errors.New("manifest is damaged")
		}
		if _, dup := want[e.Path]; dup {
			return nil, errors.New("manifest is damaged")
		}
		want[e.Path] = e
	}
	if err := sc.Err(); err != nil {
		return nil, errors.New("manifest is damaged")
	}
	return want, nil
}

// treeCheck is what verifyTree found.
type treeCheck struct {
	Files   int   // files read
	Bytes   int64 // bytes read
	Removed int   // files and folders that were not in the manifest
}

// verifyTree compares the tree with its manifest. Every listed file,
// folder and symlink must be there with the listed kind, mode, size,
// target and content: anything else is errTreeChanged. What is there but
// not listed (a cache a tool wrote beside its files, or a file put there
// to be found later) is removed, so after a nil error the tree holds
// exactly what the manifest lists.
func verifyTree(base string, roots []string, manifest []byte, workers int) (treeCheck, error) {
	var res treeCheck
	want, err := parseManifest(manifest)
	if err != nil {
		return res, fmt.Errorf("%w: %v", errTreeChanged, err)
	}
	got, other, err := scanTree(base, roots)
	if err != nil {
		return res, err
	}
	var extra []string
	seen := 0
	kept := got[:0]
	for _, e := range got {
		w, ok := want[e.Path]
		if !ok {
			extra = append(extra, e.Path)
			continue
		}
		seen++
		if e.Kind != w.Kind || e.Mode != w.Mode || e.Size != w.Size || e.Link != w.Link {
			return res, fmt.Errorf("%w: %s", errTreeChanged, filepath.Base(e.Path))
		}
		kept = append(kept, e)
	}
	if seen != len(want) {
		return res, fmt.Errorf("%w: files are missing", errTreeChanged)
	}
	if err := hashFiles(base, kept, workers); err != nil {
		return res, err
	}
	for _, e := range kept {
		if e.Kind != "f" {
			continue
		}
		if e.Sum != want[e.Path].Sum {
			return res, fmt.Errorf("%w: %s", errTreeChanged, filepath.Base(e.Path))
		}
		res.Files++
		res.Bytes += e.Size
	}
	// Longest paths first, so a folder's contents go before the folder.
	extra = append(extra, other...)
	sort.Slice(extra, func(i, j int) bool { return len(extra[i]) > len(extra[j]) })
	for _, rel := range extra {
		if err := os.RemoveAll(filepath.Join(base, filepath.FromSlash(rel))); err != nil {
			return res, err
		}
		res.Removed++
	}
	return res, nil
}

// installed is the agent's record of one tool or runtime layer.
type installed struct {
	base     string   // the folder the paths are relative to
	roots    []string // what belongs to it under base
	manifest string   // where its manifest is kept
	key      string   // its name in the agent's memory of what was checked
}

// haveReply follows "ok" on a tool install, a finished runtime layer and a
// "have" that found the thing present.
type haveReply struct {
	// Manifest is the SHA-256 of the manifest of what is installed. The
	// host keeps it and sends it with the next "have".
	Manifest string `json:"manifest"`
	// Files and Bytes are what was read to check it, Removed what was
	// there without being listed, and Millis how long the check took.
	Files   int   `json:"files"`
	Bytes   int64 `json:"bytes"`
	Removed int   `json:"removed"`
	Millis  int64 `json:"ms"`
}

func (a *Agent) toolRecord(name string) installed {
	return installed{
		base:     a.tools,
		roots:    []string{name, "." + name + ".bin", name + ".root", name + ".wheels", name + ".site"},
		manifest: filepath.Join(a.haveDir(), name+".manifest"),
		key:      "tool/" + name,
	}
}

func (a *Agent) runtimeRecord(name, version string) installed {
	base := filepath.Join(a.runtimes, name)
	return installed{
		base:     base,
		roots:    []string{version},
		manifest: filepath.Join(base, version+".manifest"),
		key:      "runtime/" + name + "/" + version,
	}
}

// record writes the manifest of what was just installed. toolMu is held.
func (a *Agent) record(in installed) (haveReply, error) {
	manifest, err := buildManifest(in.base, in.roots)
	if err != nil {
		return haveReply{}, err
	}
	if err := os.MkdirAll(filepath.Dir(in.manifest), 0o700); err != nil {
		return haveReply{}, err
	}
	if err := os.WriteFile(in.manifest, manifest, 0o600); err != nil {
		return haveReply{}, err
	}
	digest := manifestDigest(manifest)
	a.checked[in.key] = digest
	return haveReply{Manifest: digest}, nil
}

// check answers whether what is installed is still what was recorded.
// expected is the manifest digest the host kept from the install, or ""
// from a host that keeps none. toolMu is held.
//
// Something installed before manifests were kept has none: with no
// expected digest it is recorded as it is now; with one it is not present.
// A tree is read once per start of the vault: a second "have" for the same
// manifest is answered from memory.
func (a *Agent) check(in installed, expected string) (haveReply, error) {
	manifest, err := os.ReadFile(in.manifest)
	if os.IsNotExist(err) && expected == "" {
		return a.record(in)
	}
	if err != nil {
		return haveReply{}, errTreeChanged
	}
	digest := manifestDigest(manifest)
	if expected != "" && expected != digest {
		return haveReply{}, errTreeChanged
	}
	if a.checked[in.key] == digest {
		return haveReply{Manifest: digest}, nil
	}
	start := time.Now()
	res, err := verifyTree(in.base, in.roots, manifest, hashWorkers())
	if err != nil {
		return haveReply{}, err
	}
	a.checked[in.key] = digest
	return haveReply{Manifest: digest, Files: res.Files, Bytes: res.Bytes, Removed: res.Removed, Millis: time.Since(start).Milliseconds()}, nil
}

// forget drops the record of a tool or layer that is being replaced or
// removed. toolMu is held.
func (a *Agent) forget(in installed) {
	delete(a.checked, in.key)
	_ = os.Remove(in.manifest)
}
