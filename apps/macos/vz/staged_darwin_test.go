//go:build darwin

package vz

import (
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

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

// A copy that was not looked at right after it was made may have been
// opened for writing in between and put back to read-only: its change
// time then says nothing. Such a copy is made again.
func TestSlowCopyIsMadeAgain(t *testing.T) {
	fx := newBootFixture(t)
	defer func(gap time.Duration, tries int) { birthGap, birthTries, afterClone = gap, tries, nil }(birthGap, birthTries)
	// A wide bound, so that only the pauses made here count as one.
	birthGap, birthTries = 100*time.Millisecond, 3

	// What a program does that stops the app right after the copy
	// exists: take a writable descriptor and restore the mode.
	var held []*os.File
	defer func() {
		for _, f := range held {
			f.Close()
		}
	}()
	touched := map[string]uint64{}
	made := map[string]int{}
	afterClone = func(path string) {
		made[path]++
		if made[path] > 1 {
			return
		}
		must(t, os.Chmod(path, 0o600))
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		must(t, err)
		held = append(held, f)
		must(t, os.Chmod(path, 0o400))
		var st syscall.Stat_t
		must(t, syscall.Stat(path, &st))
		touched[path] = st.Ino
		time.Sleep(3 * birthGap)
	}
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	for _, sf := range s.files {
		if made[sf.path] != 2 {
			t.Fatalf("%s was made %d times", filepath.Base(sf.path), made[sf.path])
		}
		if sf.seen.ino == touched[sf.path] {
			t.Fatalf("%s: the copy that was opened for writing is the one that boots", filepath.Base(sf.path))
		}
	}
	if err := s.confirm(); err != nil {
		t.Fatal(err)
	}

	// When every copy is slow the start is refused, not waved through.
	afterClone = func(string) { time.Sleep(3 * birthGap) }
	if s, err := stageImages(fx.src, fx.pins, fx.base); err == nil {
		s.close()
		t.Fatal("copies that were all made with a pause were accepted")
	}
	if left, _ := os.ReadDir(fx.base); len(left) != 1 {
		t.Fatalf("refused copies were left behind: %v", left)
	}
}

// The real bound is one a Mac can meet: the copies are made, if not at
// the first try.
func TestCopyIsMadeWithinTheBound(t *testing.T) {
	fx := newBootFixture(t)
	made := 0
	afterClone = func(string) { made++ }
	defer func() { afterClone = nil }()
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	s.close()
	t.Logf("copies made for two files: %d", made)
}

// An app that was stopped and continued while a vault starts does the
// start again: the key is not sent on that try.
func TestContinuedAppStartsAgain(t *testing.T) {
	fx := newBootFixture(t)
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.confirm(); err != nil {
		t.Fatal(err)
	}
	before := continues()
	must(t, syscall.Kill(os.Getpid(), syscall.SIGCONT))
	for deadline := time.Now().Add(5 * time.Second); continues() == before; {
		if time.Now().After(deadline) {
			t.Fatal("the continue signal never arrived")
		}
		time.Sleep(time.Millisecond)
	}
	if err := s.confirm(); !errors.Is(err, errRestage) {
		t.Fatalf("after a continue: %v", err)
	}
	// The next try starts clean.
	s2, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.close()
	if err := s2.confirm(); err != nil {
		t.Fatal(err)
	}
}

// The boot files' folder is somewhere other programs can write. A pipe,
// a link or an endless file there is refused, not waited for or read to
// the end.
func TestSourceCopyTakesOnlyABoundedRegularFile(t *testing.T) {
	dir := t.TempDir()
	to := func() string {
		p := filepath.Join(dir, "out")
		_ = os.Remove(p)
		return p
	}
	pipe := filepath.Join(dir, "pipe")
	must(t, syscall.Mkfifo(pipe, 0o600))
	if err := returnsSoon(t, "copy", func() error { return copyFile(pipe, to(), 1<<20) }); err == nil {
		t.Fatal("a pipe was copied")
	}
	link := filepath.Join(dir, "link")
	must(t, os.Symlink("/dev/zero", link))
	if err := returnsSoon(t, "copy", func() error { return copyFile(link, to(), 1<<20) }); err == nil {
		t.Fatal("a link was followed")
	}
	if err := returnsSoon(t, "copy", func() error { return copyFile("/dev/zero", to(), 1<<20) }); err == nil {
		t.Fatal("a device was copied")
	}
	big := filepath.Join(dir, "big")
	must(t, os.WriteFile(big, make([]byte, 4096), 0o600))
	if err := copyFile(big, to(), 4095); err == nil {
		t.Fatal("a file over the cap was copied")
	}
	if _, err := os.Stat(filepath.Join(dir, "out")); !os.IsNotExist(err) {
		t.Fatalf("a refused copy was left behind: %v", err)
	}
	out := to()
	if err := copyFile(big, out, 4096); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(out); err != nil || st.Size() != 4096 || st.Mode().Perm() != 0o400 {
		t.Fatalf("copy: %v, %v", st, err)
	}
}
