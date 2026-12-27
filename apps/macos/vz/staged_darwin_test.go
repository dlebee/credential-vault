//go:build darwin

package vz

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/apps/bootsum"
)

type bootFixture struct {
	src  imageFiles
	pins bootsum.Pins
	base string
}

func newBootFixture(t *testing.T) bootFixture {
	t.Helper()
	dir := t.TempDir()
	fx := bootFixture{
		src:  imageFiles{Kernel: filepath.Join(dir, "Image"), Initrd: filepath.Join(dir, "initramfs.gz")},
		pins: bootsum.Pins{},
		base: t.TempDir(),
	}
	for path, content := range map[string]string{fx.src.Kernel: "the kernel", fx.src.Initrd: "the initramfs"} {
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		fx.pins[filepath.Base(path)] = sha256.Sum256([]byte(content))
	}
	return fx
}

func TestStageImagesMatch(t *testing.T) {
	fx := newBootFixture(t)
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(s.Kernel) == filepath.Dir(fx.src.Kernel) {
		t.Fatal("the guest would boot from the folder others can write")
	}
	for path, want := range map[string]string{s.Kernel: "the kernel", s.Initrd: "the initramfs"} {
		got, err := os.ReadFile(path)
		if err != nil || string(got) != want {
			t.Fatalf("%s: %q, %v", path, got, err)
		}
		st, err := os.Stat(path)
		if err != nil || st.Mode().Perm() != 0o400 {
			t.Fatalf("%s: mode %v, %v", path, st.Mode(), err)
		}
	}
	// Changing the source after the check changes nothing the guest reads.
	if err := os.WriteFile(fx.src.Initrd, []byte("another initramfs"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(s.Initrd); string(got) != "the initramfs" {
		t.Fatalf("copy followed its source: %q", got)
	}
	if err := s.confirm(); err != nil {
		t.Fatalf("untouched copies: %v", err)
	}
	s.close()
	if _, err := os.Stat(s.dir); !os.IsNotExist(err) {
		t.Fatalf("copies left behind: %v", err)
	}
}

func TestStageImagesMismatch(t *testing.T) {
	fx := newBootFixture(t)
	if err := os.WriteFile(fx.src.Initrd, []byte("an initramfs that keeps the key"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := stageImages(fx.src, fx.pins, fx.base)
	if !errors.Is(err, bootsum.ErrMismatch) || !strings.Contains(err.Error(), "initramfs.gz") {
		t.Fatalf("err %v", err)
	}
	if left, _ := os.ReadDir(fx.base); len(left) != 0 {
		t.Fatalf("a refused copy was left behind: %v", left)
	}

	// A file the build has no digest for is refused too.
	fx = newBootFixture(t)
	delete(fx.pins, "Image")
	if _, err := stageImages(fx.src, fx.pins, fx.base); !errors.Is(err, bootsum.ErrNoPins) {
		t.Fatalf("err %v", err)
	}
}

// Between the hash and the guest reading the files, another program of
// the same user can reach the copies. Whatever it does is seen before the
// key is sent, also when it puts everything back.
func TestStagedImagesSwappedBeforeTheKey(t *testing.T) {
	evil := []byte("an initramfs that keeps the key")
	cases := []struct {
		name string
		do   func(t *testing.T, s *stagedImages)
	}{
		{"content changed in place and restored", func(t *testing.T, s *stagedImages) {
			orig, _ := os.ReadFile(s.Initrd)
			must(t, os.Chmod(s.Initrd, 0o600))
			must(t, os.WriteFile(s.Initrd, evil, 0o600))
			must(t, os.WriteFile(s.Initrd, orig, 0o600))
			must(t, os.Chmod(s.Initrd, 0o400))
		}},
		{"opened for writing, nothing written yet", func(t *testing.T, s *stagedImages) {
			must(t, os.Chmod(s.Initrd, 0o600))
			f, err := os.OpenFile(s.Initrd, os.O_RDWR, 0)
			must(t, err)
			t.Cleanup(func() { f.Close() })
			must(t, os.Chmod(s.Initrd, 0o400))
		}},
		{"file replaced", func(t *testing.T, s *stagedImages) {
			must(t, os.Remove(s.Kernel))
			must(t, os.WriteFile(s.Kernel, evil, 0o400))
		}},
		{"file renamed away and back", func(t *testing.T, s *stagedImages) {
			aside := s.Kernel + ".aside"
			must(t, os.Rename(s.Kernel, aside))
			must(t, os.WriteFile(s.Kernel, evil, 0o400))
			must(t, os.Rename(aside, s.Kernel))
		}},
		{"folder renamed away and back", func(t *testing.T, s *stagedImages) {
			aside := s.dir + ".aside"
			must(t, os.Rename(s.dir, aside))
			must(t, os.Mkdir(s.dir, 0o700))
			must(t, os.Remove(s.dir))
			must(t, os.Rename(aside, s.dir))
		}},
		{"folder replaced", func(t *testing.T, s *stagedImages) {
			must(t, os.Rename(s.dir, s.dir+".aside"))
			must(t, os.Mkdir(s.dir, 0o700))
			must(t, os.WriteFile(s.Kernel, []byte("the kernel"), 0o400))
			must(t, os.WriteFile(s.Initrd, evil, 0o400))
		}},
		{"file added to the folder", func(t *testing.T, s *stagedImages) {
			must(t, os.WriteFile(filepath.Join(s.dir, "extra"), nil, 0o600))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fx := newBootFixture(t)
			s, err := stageImages(fx.src, fx.pins, fx.base)
			if err != nil {
				t.Fatal(err)
			}
			defer s.close()
			if err := s.confirm(); err != nil {
				t.Fatalf("before the change: %v", err)
			}
			tc.do(t, s)
			if err := s.confirm(); err == nil {
				t.Fatal("the change went unseen: the key would have been sent")
			}
		})
	}
}

// The copy cannot be opened for writing as it is.
func TestStagedCopyIsReadOnly(t *testing.T) {
	fx := newBootFixture(t)
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if os.Geteuid() == 0 {
		t.Skip("root opens anything")
	}
	if f, err := os.OpenFile(s.Kernel, os.O_RDWR, 0); err == nil {
		f.Close()
		t.Fatal("the checked copy opened for writing")
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestHeldPath(t *testing.T) {
	const me = 501
	tree := map[string]owner{
		"/":                 {0, 0o755, true},
		"/Users":            {0, 0o755, true},
		"/Users/me":         {me, 0o750, true},
		"/Users/me/sub":     {me, 0o700, true},
		"/Users/other":      {502, 0o755, true},
		"/private":          {0, 0o755, true},
		"/private/tmp":      {0, 0o1777, true},
		"/private/tmp/mine": {me, 0o700, true},
		"/Users/me/open":    {me, 0o777, true},
		"/Users/me/file":    {me, 0o600, false},
	}
	lstat := func(p string) (owner, error) {
		o, ok := tree[p]
		if !ok {
			return owner{}, os.ErrNotExist
		}
		return o, nil
	}
	for dir, ok := range map[string]bool{
		"/Users/me":         true,
		"/Users/me/sub":     false, // its parent is this user's: it can be renamed
		"/Users/other":      false,
		"/private/tmp/mine": false, // anyone can make entries in its parent
		"/Users/me/open":    false,
		"/Users/me/file":    false,
		"/":                 false,
		"/missing":          false,
		"relative":          false,
	} {
		err := heldPath(dir, me, lstat)
		if (err == nil) != ok {
			t.Errorf("%s: held %v, err %v", dir, !ok, err)
		}
	}
}

// On a Mac one of the candidates is always usable.
func TestStageBase(t *testing.T) {
	base, err := stageBase()
	if err != nil {
		t.Fatal(err)
	}
	if err := heldPath(base, uint32(os.Geteuid()), lstatOwner); err != nil {
		t.Fatal(err)
	}
}
