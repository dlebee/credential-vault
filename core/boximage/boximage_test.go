package boximage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"

	"github.com/dlebee/credential-vault/core/ports/releases"
)

type fakeSource struct {
	files     map[string][]byte
	immutable bool
	tag       string
	opened    []string
}

func (s *fakeSource) Latest(context.Context, releases.Repo) (releases.Release, error) {
	return releases.Release{}, releases.ErrNotFound
}

func (s *fakeSource) Get(_ context.Context, repo releases.Repo, tag string) (releases.Release, error) {
	if repo.Path != Path || tag != s.tag {
		return releases.Release{}, releases.ErrNotFound
	}
	rel := releases.Release{Tag: tag, RepoID: 1, Immutable: s.immutable}
	for n, b := range s.files {
		rel.Assets = append(rel.Assets, releases.Asset{Name: n, Size: int64(len(b)), URL: "mem://" + n})
	}
	return rel, nil
}

func (s *fakeSource) Open(_ context.Context, a releases.Asset) (io.ReadCloser, error) {
	s.opened = append(s.opened, a.Name)
	return io.NopCloser(bytes.NewReader(s.files[a.Name])), nil
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// release builds an image release the way CI does: an image for arm64
// and one for amd64, in one release. It returns arm64's image.
func release(t *testing.T) (*fakeSource, map[string][]byte) {
	t.Helper()
	src, imgs := releaseFor(t, "arm64", "amd64")
	return src, imgs["arm64"]
}

func releaseFor(t *testing.T, arches ...string) (*fakeSource, map[string]map[string][]byte) {
	t.Helper()
	files := map[string][]byte{}
	imgs := map[string]map[string][]byte{}
	for i, arch := range arches {
		r := rand.New(rand.NewSource(int64(i + 1)))
		disk := make([]byte, 3<<20)
		for i := range disk {
			disk[i] = byte(r.Intn(8)) // compressible, like a filesystem
		}
		img := map[string][]byte{"Image": []byte("kernel " + arch), "initramfs.gz": []byte("initrd " + arch), "disk.img": disk}
		imgs[arch] = img
		var z bytes.Buffer
		enc, _ := zstd.NewWriter(&z)
		enc.Write(disk)
		enc.Close()
		zb := z.Bytes()
		half := len(zb) / 2
		p := arch + "-"
		files[p+"Image"] = img["Image"]
		files[p+"initramfs.gz"] = img["initramfs.gz"]
		files[p+"disk.img.zst.00"] = zb[:half]
		files[p+"disk.img.zst.01"] = zb[half:]
		files[p+"loginbox.SHA256SUMS"] = []byte(fmt.Sprintf("%s  Image\n%s  initramfs.gz\n%s  disk.img\n", sum(img["Image"]), sum(img["initramfs.gz"]), sum(disk)))
	}
	src := &fakeSource{files: files, immutable: true, tag: "loginbox/v" + Version}
	src.resum()
	return src, imgs
}

// resum rewrites SHA256SUMS over every other asset, as package.sh does.
func (s *fakeSource) resum() {
	var names []string
	for n := range s.files {
		if n != "SHA256SUMS" {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var sums strings.Builder
	for _, n := range names {
		fmt.Fprintf(&sums, "%s  %s\n", sum(s.files[n]), n)
	}
	s.files["SHA256SUMS"] = []byte(sums.String())
}

func fetcher(t *testing.T, src releases.Source) *Fetcher {
	return &Fetcher{Dir: filepath.Join(t.TempDir(), "loginbox"), Source: src, Repo: releases.Repo{Owner: "dlebee", Name: "credential-vault"}, Arch: "arm64"}
}

func TestFetchInstallsTheImage(t *testing.T) {
	src, img := release(t)
	f := fetcher(t, src)
	if f.Installed() {
		t.Fatal("installed before fetching")
	}
	var last Progress
	if err := f.Fetch(context.Background(), func(p Progress) { last = p }); err != nil {
		t.Fatal(err)
	}
	if !f.Installed() || last.Total == 0 || last.Done != last.Total {
		t.Fatalf("installed %v progress %+v", f.Installed(), last)
	}
	for n, b := range img {
		got, err := os.ReadFile(filepath.Join(f.Dir, n))
		if err != nil || !bytes.Equal(got, b) {
			t.Fatalf("%s: %v", n, err)
		}
	}
	if err := releases.VerifyDir(f.Dir); err != nil {
		t.Fatalf("installed folder: %v", err)
	}
	ents, _ := os.ReadDir(filepath.Dir(f.Dir))
	if len(ents) != 1 {
		t.Fatalf("left behind: %v", ents)
	}
}

func TestFetchRefuses(t *testing.T) {
	cases := []struct {
		name string
		mod  func(s *fakeSource)
		want error
	}{
		{"mutable release", func(s *fakeSource) { s.immutable = false }, ErrMutable},
		{"tampered part", func(s *fakeSource) { s.files["arm64-disk.img.zst.01"][10] ^= 1 }, ErrChecksum},
		{"tampered kernel", func(s *fakeSource) { s.files["arm64-Image"] = []byte("kernEl") }, ErrChecksum},
		{"extra asset", func(s *fakeSource) { s.files["evil.sh"] = []byte("x") }, ErrAssets},
		{"extra asset, listed", func(s *fakeSource) { s.files["evil.sh"] = []byte("x"); s.resum() }, ErrAssets},
		{"unprefixed asset, listed", func(s *fakeSource) { s.files["Image"] = []byte("x"); s.resum() }, ErrAssets},
		{"missing part", func(s *fakeSource) { delete(s.files, "arm64-disk.img.zst.01") }, ErrAssets},
		{"part gap", func(s *fakeSource) {
			s.files["arm64-disk.img.zst.02"] = s.files["arm64-disk.img.zst.01"]
			delete(s.files, "arm64-disk.img.zst.01")
			s.resum()
		}, ErrAssets},
		{"other arch missing its listed part", func(s *fakeSource) { delete(s.files, "amd64-disk.img.zst.00") }, ErrAssets},
		{"no image for this arch", func(s *fakeSource) {
			for n := range s.files {
				if strings.HasPrefix(n, "arm64-") {
					delete(s.files, n)
				}
			}
			s.resum()
		}, ErrAssets},
		{"no sums", func(s *fakeSource) { delete(s.files, "SHA256SUMS") }, ErrAssets},
		{"other version", func(s *fakeSource) { s.tag = "loginbox/v9.9.9" }, releases.ErrNotFound},
	}
	for _, c := range cases {
		src, _ := release(t)
		c.mod(src)
		f := fetcher(t, src)
		err := f.Fetch(context.Background(), nil)
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if f.Installed() {
			t.Errorf("%s: installed anyway", c.name)
		}
		if ents, _ := os.ReadDir(filepath.Dir(f.Dir)); len(ents) != 0 {
			t.Errorf("%s: left behind %v", c.name, ents)
		}
	}
}

// The disk's digest is checked after decompression: parts that match the
// release list but decompress to another disk are refused.
func TestFetchChecksTheJoinedDisk(t *testing.T) {
	src, _ := release(t)
	lines := strings.Split(string(src.files["arm64-loginbox.SHA256SUMS"]), "\n")
	lines[2] = strings.Repeat("0", 64) + "  disk.img"
	src.files["arm64-loginbox.SHA256SUMS"] = []byte(strings.Join(lines, "\n"))
	src.resum()
	f := fetcher(t, src)
	if err := f.Fetch(context.Background(), nil); !errors.Is(err, ErrChecksum) {
		t.Fatalf("got %v", err)
	}
	if f.Installed() {
		t.Fatal("installed a disk that does not match")
	}
}

// A new image replaces the old in one swap; a failed fetch keeps the old.
func TestFetchKeepsOldImageOnFailure(t *testing.T) {
	src, _ := release(t)
	f := fetcher(t, src)
	if err := f.Fetch(context.Background(), nil); err != nil {
		t.Fatal(err)
	}
	src.files["arm64-Image"] = []byte("other")
	if err := f.Fetch(context.Background(), nil); !errors.Is(err, ErrChecksum) {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(f.Dir, "Image")); string(b) != "kernel arm64" {
		t.Fatalf("old image lost: %q", b)
	}
}

// Each Mac gets its own architecture's image, and downloads nothing else.
func TestFetchTakesThisArchitecture(t *testing.T) {
	for _, arch := range []string{"arm64", "amd64"} {
		src, imgs := releaseFor(t, "arm64", "amd64")
		f := fetcher(t, src)
		f.Arch = arch
		var last Progress
		if err := f.Fetch(context.Background(), func(p Progress) { last = p }); err != nil {
			t.Fatalf("%s: %v", arch, err)
		}
		for n, b := range imgs[arch] {
			got, err := os.ReadFile(filepath.Join(f.Dir, n))
			if err != nil || !bytes.Equal(got, b) {
				t.Fatalf("%s: %s: %v", arch, n, err)
			}
		}
		var want int64
		for _, n := range src.opened {
			if n != "SHA256SUMS" && !strings.HasPrefix(n, arch+"-") {
				t.Errorf("%s: downloaded %s", arch, n)
			}
			if n != "SHA256SUMS" {
				want += int64(len(src.files[n]))
			}
		}
		if last.Total != want || last.Done != want {
			t.Errorf("%s: progress %+v, want %d", arch, last, want)
		}
	}
}

// Without an image for this Mac, nothing is downloaded.
func TestFetchRefusesAnotherArchitecture(t *testing.T) {
	src, _ := releaseFor(t, "arm64")
	f := fetcher(t, src)
	f.Arch = "amd64"
	if err := f.Fetch(context.Background(), nil); !errors.Is(err, ErrAssets) {
		t.Fatalf("got %v", err)
	}
	if len(src.opened) != 1 || f.Installed() {
		t.Fatalf("opened %v, installed %v", src.opened, f.Installed())
	}
}

// The default is this binary's architecture.
func TestFetchDefaultsToThisBinary(t *testing.T) {
	if got := (&Fetcher{}).arch(); got != runtime.GOARCH {
		t.Fatalf("arch %q", got)
	}
}

func TestFetchStopsWhenCancelled(t *testing.T) {
	src, _ := release(t)
	f := fetcher(t, src)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := f.Fetch(ctx, nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if f.Installed() {
		t.Fatal("installed after cancel")
	}
}

// The app's image version is the one the image folder declares.
func TestVersionMatchesTheImageFolder(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "apps", "macos", "images", "loginbox", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(b)) != Version {
		t.Fatalf("VERSION %q, boximage.Version %q", strings.TrimSpace(string(b)), Version)
	}
}
