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
	if !strings.HasPrefix(tag, repo.Path+"/v") || tag != s.tag {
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

// release builds an image release the way CI does.
func release(t *testing.T) (*fakeSource, map[string][]byte) {
	t.Helper()
	r := rand.New(rand.NewSource(1))
	disk := make([]byte, 3<<20)
	for i := range disk {
		disk[i] = byte(r.Intn(8)) // compressible, like a filesystem
	}
	img := map[string][]byte{"Image": []byte("kernel"), "initramfs.gz": []byte("initrd"), "disk.img": disk}
	var z bytes.Buffer
	enc, _ := zstd.NewWriter(&z)
	enc.Write(disk)
	enc.Close()
	zb := z.Bytes()
	half := len(zb) / 2
	files := map[string][]byte{
		"Image":           img["Image"],
		"initramfs.gz":    img["initramfs.gz"],
		"disk.img.zst.00": zb[:half],
		"disk.img.zst.01": zb[half:],
	}
	files["loginbox.SHA256SUMS"] = []byte(fmt.Sprintf("%s  Image\n%s  initramfs.gz\n%s  disk.img\n", sum(img["Image"]), sum(img["initramfs.gz"]), sum(disk)))
	var sums strings.Builder
	for _, n := range []string{"Image", "initramfs.gz", "loginbox.SHA256SUMS", "disk.img.zst.00", "disk.img.zst.01"} {
		fmt.Fprintf(&sums, "%s  %s\n", sum(files[n]), n)
	}
	files["SHA256SUMS"] = []byte(sums.String())
	return &fakeSource{files: files, immutable: true, tag: "loginbox/v" + Version}, img
}

func fetcher(t *testing.T, src releases.Source) *Fetcher {
	return &Fetcher{Dir: filepath.Join(t.TempDir(), "loginbox"), Source: src, Arch: "arm64", Repo: releases.Repo{Owner: "dlebee", Name: "credential-vault"}}
}

// Each Mac gets the image for its own processor, never the other one.
func TestFetchPicksTheProcessor(t *testing.T) {
	for arch, tag := range map[string]string{"arm64": "loginbox/v" + Version, "amd64": "loginbox-amd64/v" + Version} {
		for _, served := range []string{"loginbox/v" + Version, "loginbox-amd64/v" + Version} {
			src, _ := release(t)
			src.tag = served
			f := fetcher(t, src)
			f.Arch = arch
			if err := f.Fetch(context.Background(), nil); (err == nil) != (served == tag) {
				t.Errorf("%s with only %s: %v", arch, served, err)
			}
		}
	}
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
	if v, _ := os.ReadFile(filepath.Join(f.Dir, "VERSION")); string(v) != Version+"\n" {
		t.Fatalf("installed version %q", v)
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
		{"tampered part", func(s *fakeSource) { s.files["disk.img.zst.01"][10] ^= 1 }, ErrChecksum},
		{"tampered kernel", func(s *fakeSource) { s.files["Image"] = []byte("kernEl") }, ErrChecksum},
		{"extra asset", func(s *fakeSource) { s.files["evil.sh"] = []byte("x") }, ErrAssets},
		{"missing part", func(s *fakeSource) { delete(s.files, "disk.img.zst.01") }, ErrAssets},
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
	bad := strings.Replace(string(src.files["loginbox.SHA256SUMS"]), "  disk.img", "  disk.img", 1)
	lines := strings.Split(bad, "\n")
	lines[2] = strings.Repeat("0", 64) + "  disk.img"
	src.files["loginbox.SHA256SUMS"] = []byte(strings.Join(lines, "\n"))
	var sums strings.Builder
	for _, n := range []string{"Image", "initramfs.gz", "loginbox.SHA256SUMS", "disk.img.zst.00", "disk.img.zst.01"} {
		fmt.Fprintf(&sums, "%s  %s\n", sum(src.files[n]), n)
	}
	src.files["SHA256SUMS"] = []byte(sums.String())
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
	src.files["Image"] = []byte("other")
	if err := f.Fetch(context.Background(), nil); !errors.Is(err, ErrChecksum) {
		t.Fatalf("got %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(f.Dir, "Image")); string(b) != "kernel" {
		t.Fatalf("old image lost: %q", b)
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
