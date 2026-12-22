// Package boximage gets the throwaway login box's image: on first use the
// app downloads it from the official repository's release
// loginbox/v<Version> (Intel Macs: loginbox-amd64/v<Version>), checks it,
// and installs it into <root>/loginbox.
// The installed folder records its version. An app that uses another version
// counts it as not installed, fetches its own on the next use, and deletes
// the old one once the new one is in place.
//
// The checks are those of plugin releases: the repository id is pinned by
// the release source, the release must be immutable, and every asset must
// match the release's SHA256SUMS, which lists exactly the assets. The disk
// is published zstd-compressed in parts (each under the per-asset cap);
// after joining and decompressing them, the installed files (Image,
// initramfs.gz, disk.img) must match loginbox.SHA256SUMS, itself one of
// the checked assets. Nothing is installed unless every check passes, and
// the folder is swapped in whole, so a half-written image never counts.
package boximage

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"

	"github.com/klauspost/compress/zstd"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

// Version is the image this app uses. It equals the VERSION file of
// apps/macos/images/loginbox (a test checks it).
const Version = "0.1.0"

// Path is the release path on Apple silicon: tags are loginbox/v<version>.
// PathAMD64 is the one on Intel Macs, with the same layout.
const (
	Path      = "loginbox"
	PathAMD64 = "loginbox-amd64"
)

// The files the box boots, and the checksum lists.
const (
	kernelFile    = "Image"
	initrdFile    = "initramfs.gz"
	diskFile      = "disk.img"
	sumsFile      = "SHA256SUMS"
	installedSums = "loginbox.SHA256SUMS"
	versionFile   = "VERSION"
	tmpPrefix     = ".loginbox-get-"
	partPrefix    = "disk.img.zst."
	// maxSums bounds the checksum files read into memory.
	maxSums = 64 << 10
	// maxDisk bounds the decompressed disk.
	maxDisk = 8 << 30
)

var partRE = regexp.MustCompile(`^disk\.img\.zst\.[0-9]{2}$`)

var (
	// ErrMutable means the release is not marked immutable.
	ErrMutable = errors.New("boximage: the release is not immutable")
	// ErrAssets means the release does not hold exactly the expected files.
	ErrAssets = errors.New("boximage: the release does not hold the expected files")
	// ErrChecksum means a file does not match its listed checksum.
	ErrChecksum = errors.New("boximage: checksum mismatch")
	// ErrBusy means a fetch is already running.
	ErrBusy = errors.New("boximage: already getting the image")
)

// Progress is a running fetch: bytes downloaded of the release's total.
type Progress struct {
	Done  int64
	Total int64
}

// Fetcher installs one image version into Dir.
type Fetcher struct {
	// Dir is <root>/loginbox.
	Dir string
	// Source reads releases; for the official repository its id is pinned.
	Source releases.Source
	// Repo is the official repository; Path is set from Arch.
	Repo releases.Repo
	// Version is the image version; "" means [Version].
	Version string
	// Arch is the Mac's processor, "arm64" or "amd64"; "" means this Mac's.
	Arch string
	// AllowMutable accepts a release that is not immutable (tests and local
	// folders only).
	AllowMutable bool

	mu      sync.Mutex
	running bool
}

// Installed reports whether this app's image version is in Dir: the three
// files the box boots and a matching VERSION. It does not hash them: they
// were checked when installed.
func (f *Fetcher) Installed() bool {
	v, err := os.ReadFile(filepath.Join(f.Dir, versionFile))
	if err != nil || strings.TrimSpace(string(v)) != f.version() {
		return false
	}
	for _, n := range []string{kernelFile, initrdFile, diskFile} {
		st, err := os.Stat(filepath.Join(f.Dir, n))
		if err != nil || !st.Mode().IsRegular() || st.Size() == 0 {
			return false
		}
	}
	return true
}

// Clean removes what an interrupted fetch left next to Dir. Call it at
// start, before any fetch. An image moved aside by a swap that did not
// finish is put back.
func (f *Fetcher) Clean() error {
	if f.Dir == "" {
		return nil
	}
	parent := filepath.Dir(f.Dir)
	ents, err := os.ReadDir(parent)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var errs []error
	for _, e := range ents {
		if e.IsDir() && strings.HasPrefix(e.Name(), tmpPrefix) {
			errs = append(errs, os.RemoveAll(filepath.Join(parent, e.Name())))
		}
	}
	old := f.Dir + oldSuffix
	if _, err := os.Lstat(old); err == nil {
		if _, err := os.Lstat(f.Dir); errors.Is(err, os.ErrNotExist) {
			errs = append(errs, os.Rename(old, f.Dir))
		} else {
			errs = append(errs, os.RemoveAll(old))
		}
	}
	return errors.Join(errs...)
}

func (f *Fetcher) version() string {
	if f.Version != "" {
		return f.Version
	}
	return Version
}

func (f *Fetcher) path() string {
	arch := f.Arch
	if arch == "" {
		arch = runtime.GOARCH
	}
	if arch == "amd64" {
		return PathAMD64
	}
	return Path
}

// Fetch downloads, checks and installs the image. progress, if set, is
// called as bytes arrive. Only one fetch runs at a time.
func (f *Fetcher) Fetch(ctx context.Context, progress func(Progress)) error {
	f.mu.Lock()
	if f.running {
		f.mu.Unlock()
		return ErrBusy
	}
	f.running = true
	f.mu.Unlock()
	defer func() {
		f.mu.Lock()
		f.running = false
		f.mu.Unlock()
	}()
	if f.Dir == "" || f.Source == nil {
		return errors.New("boximage: not configured")
	}
	repo := f.Repo
	repo.Path = f.path()
	rel, err := f.Source.Get(ctx, repo, repo.Path+"/v"+f.version())
	if err != nil {
		return fmt.Errorf("boximage: release %s/v%s: %w", repo.Path, f.version(), err)
	}
	if !rel.Immutable && !f.AllowMutable {
		return ErrMutable
	}
	assets := map[string]releases.Asset{}
	var total int64
	for _, a := range rel.Assets {
		if _, dup := assets[a.Name]; dup {
			return fmt.Errorf("%w: %s twice", ErrAssets, a.Name)
		}
		assets[a.Name] = a
		if a.Name != sumsFile {
			total += a.Size
		}
	}
	sumsAsset, ok := assets[sumsFile]
	if !ok {
		return fmt.Errorf("%w: no %s", ErrAssets, sumsFile)
	}
	sums, err := f.readSmall(ctx, sumsAsset)
	if err != nil {
		return err
	}
	want, err := releases.ParseSums(sums)
	if err != nil {
		return fmt.Errorf("boximage: %s: %w", sumsFile, err)
	}
	parts, err := checkAssetSet(assets, want)
	if err != nil {
		return err
	}

	parent := filepath.Dir(f.Dir)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, tmpPrefix)
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)

	var done int64
	report := func(n int64) {
		done += n
		if progress != nil {
			progress(Progress{Done: done, Total: total})
		}
	}
	if progress != nil {
		progress(Progress{Total: total})
	}
	// Every asset, hashed as it arrives.
	for _, name := range append([]string{kernelFile, initrdFile, installedSums}, parts...) {
		if err := f.download(ctx, assets[name], want[name], filepath.Join(tmp, name), report); err != nil {
			return err
		}
	}
	inst, err := os.ReadFile(filepath.Join(tmp, installedSums))
	if err != nil {
		return err
	}
	installed, err := releases.ParseSums(inst)
	if err != nil {
		return fmt.Errorf("boximage: %s: %w", installedSums, err)
	}
	if len(installed) != 3 || installed[kernelFile] == "" || installed[initrdFile] == "" || installed[diskFile] == "" {
		return fmt.Errorf("%w: %s must list %s, %s and %s", ErrAssets, installedSums, kernelFile, initrdFile, diskFile)
	}
	// Join and decompress the parts into disk.img.
	if err := joinParts(ctx, tmp, parts, installed[diskFile]); err != nil {
		return err
	}
	for _, n := range []string{kernelFile, initrdFile} {
		if err := hashFile(filepath.Join(tmp, n), installed[n]); err != nil {
			return err
		}
	}
	// The installed folder: the three files, their sums and the version.
	out := filepath.Join(tmp, "ready") // not "image": APFS is case-insensitive and "Image" is a file here
	if err := os.Mkdir(out, 0o755); err != nil {
		return err
	}
	for _, n := range []string{kernelFile, initrdFile, diskFile} {
		if err := os.Rename(filepath.Join(tmp, n), filepath.Join(out, n)); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(out, sumsFile), inst, 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(out, versionFile), []byte(f.version()+"\n"), 0o644); err != nil {
		return err
	}
	return swapIn(out, f.Dir)
}

// checkAssetSet requires SHA256SUMS to list exactly the release's other
// assets: Image, initramfs.gz, loginbox.SHA256SUMS and the disk parts
// numbered from 00 with no gap. It returns the parts in order.
func checkAssetSet(assets map[string]releases.Asset, want map[string]string) ([]string, error) {
	var parts []string
	for name := range assets {
		if name == sumsFile {
			continue
		}
		if _, ok := want[name]; !ok {
			return nil, fmt.Errorf("%w: %s is not in %s", ErrAssets, name, sumsFile)
		}
		switch {
		case name == kernelFile, name == initrdFile, name == installedSums:
		case partRE.MatchString(name):
			parts = append(parts, name)
		default:
			return nil, fmt.Errorf("%w: unexpected %s", ErrAssets, name)
		}
	}
	for name := range want {
		if _, ok := assets[name]; !ok {
			return nil, fmt.Errorf("%w: %s lists %s, which is missing", ErrAssets, sumsFile, name)
		}
	}
	for _, n := range []string{kernelFile, initrdFile, installedSums} {
		if _, ok := assets[n]; !ok {
			return nil, fmt.Errorf("%w: no %s", ErrAssets, n)
		}
	}
	sort.Strings(parts)
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: no disk parts", ErrAssets)
	}
	for i, p := range parts {
		if p != fmt.Sprintf("%s%02d", partPrefix, i) {
			return nil, fmt.Errorf("%w: disk parts are not numbered from 00 without a gap", ErrAssets)
		}
	}
	return parts, nil
}

func (f *Fetcher) readSmall(ctx context.Context, a releases.Asset) ([]byte, error) {
	if a.Size > maxSums {
		return nil, fmt.Errorf("%w: %s is too large", ErrAssets, a.Name)
	}
	body, err := f.Source.Open(ctx, a)
	if err != nil {
		return nil, fmt.Errorf("boximage: %s: %w", a.Name, err)
	}
	defer body.Close()
	b, err := io.ReadAll(io.LimitReader(body, maxSums+1))
	if err != nil {
		return nil, fmt.Errorf("boximage: %s: %w", a.Name, err)
	}
	if len(b) > maxSums {
		return nil, fmt.Errorf("%w: %s is too large", ErrAssets, a.Name)
	}
	return b, nil
}

type counting struct {
	w      io.Writer
	report func(int64)
}

func (c counting) Write(p []byte) (int, error) {
	n, err := c.w.Write(p)
	c.report(int64(n))
	return n, err
}

// download writes a to path, hashing it, and checks the digest.
func (f *Fetcher) download(ctx context.Context, a releases.Asset, digest, path string, report func(int64)) error {
	body, err := f.Source.Open(ctx, a)
	if err != nil {
		return fmt.Errorf("boximage: %s: %w", a.Name, err)
	}
	defer body.Close()
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(out, h, counting{w: io.Discard, report: report}), ctxReader{ctx, body})
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("boximage: %s: %w", a.Name, err)
	}
	return matchDigest(a.Name, h, digest)
}

// joinParts decompresses the parts, in order, into disk.img and checks it.
func joinParts(ctx context.Context, dir string, parts []string, digest string) error {
	readers := make([]io.Reader, 0, len(parts))
	var files []*os.File
	defer func() {
		for _, f := range files {
			f.Close()
		}
	}()
	for _, p := range parts {
		f, err := os.Open(filepath.Join(dir, p))
		if err != nil {
			return err
		}
		files = append(files, f)
		readers = append(readers, bufio.NewReaderSize(f, 1<<20))
	}
	dec, err := zstd.NewReader(io.MultiReader(readers...), zstd.WithDecoderConcurrency(1))
	if err != nil {
		return fmt.Errorf("boximage: disk: %w", err)
	}
	defer dec.Close()
	out, err := os.OpenFile(filepath.Join(dir, diskFile), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), ctxReader{ctx, io.LimitReader(dec, maxDisk+1)})
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("boximage: disk: %w", err)
	}
	if n > maxDisk {
		return fmt.Errorf("%w: the disk is larger than %d bytes", ErrAssets, int64(maxDisk))
	}
	for _, p := range parts {
		os.Remove(filepath.Join(dir, p))
	}
	return matchDigest(diskFile, h, digest)
}

func hashFile(path, digest string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return err
	}
	return matchDigest(filepath.Base(path), h, digest)
}

func matchDigest(name string, h hash.Hash, digest string) error {
	got := hex.EncodeToString(h.Sum(nil))
	if digest == "" || subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(digest))) != 1 {
		return fmt.Errorf("%w: %s", ErrChecksum, name)
	}
	return nil
}

// oldSuffix names the previous image while a swap runs.
const oldSuffix = ".old"

// swapIn replaces dst with src in one rename, keeping the old folder until
// the new one is in place. A box still running from the old one is not
// disturbed: it holds the disk open, and an open file outlives its name.
func swapIn(src, dst string) error {
	old := dst + oldSuffix
	os.RemoveAll(old)
	if _, err := os.Stat(dst); err == nil {
		if err := os.Rename(dst, old); err != nil {
			return err
		}
	}
	if err := os.Rename(src, dst); err != nil {
		os.Rename(old, dst)
		return err
	}
	os.RemoveAll(old)
	return nil
}

type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c ctxReader) Read(p []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(p)
}
