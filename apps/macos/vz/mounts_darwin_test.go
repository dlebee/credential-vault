//go:build darwin

package vz

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// otherDisk makes a small disk image holding another kernel and
// initramfs and attaches it without mounting it, as any program of this
// user can. It returns the device to mount. The test is skipped where
// that is not possible.
func otherDisk(t *testing.T) string {
	t.Helper()
	hdiutil, err := exec.LookPath("hdiutil")
	if err != nil {
		t.Skip("no hdiutil:", err)
	}
	if _, err := os.Stat("/sbin/mount"); err != nil {
		t.Skip("no mount:", err)
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "src")
	must(t, os.Mkdir(src, 0o755))
	for _, name := range []string{"Image", "initramfs.gz"} {
		must(t, os.WriteFile(filepath.Join(src, name), []byte("one that keeps the key"), 0o644))
	}
	dmg := filepath.Join(dir, "other.dmg")
	if out, err := exec.Command(hdiutil, "create", "-quiet", "-srcfolder", src, "-fs", "HFS+", "-format", "UDRO", dmg).CombinedOutput(); err != nil {
		t.Skipf("cannot make a disk image here: %v %s", err, out)
	}
	out, err := exec.Command(hdiutil, "attach", "-nomount", "-readonly", dmg).Output()
	if err != nil {
		t.Skipf("cannot attach a disk image here: %v", err)
	}
	var whole, part string
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 || !strings.HasPrefix(f[0], "/dev/disk") {
			continue
		}
		if whole == "" {
			whole = f[0]
		}
		if strings.Contains(line, "Apple_HFS") {
			part = f[0]
		}
	}
	if whole != "" {
		t.Cleanup(func() { _ = exec.Command(hdiutil, "detach", "-quiet", "-force", whole).Run() })
	}
	if part == "" {
		t.Skipf("no volume in the attached image: %s", out)
	}
	return part
}

// mountOver mounts the device on dir, or skips the test where a user may
// not. The returned func unmounts.
func mountOver(t *testing.T, dev, dir string) (unmount func()) {
	t.Helper()
	if out, err := exec.Command("/sbin/mount", "-t", "hfs", "-o", "rdonly,nobrowse", dev, dir).CombinedOutput(); err != nil {
		t.Skipf("cannot mount here: %v %s", err, out)
	}
	done := false
	unmount = func() {
		if done {
			return
		}
		done = true
		if out, err := exec.Command("/sbin/umount", dir).CombinedOutput(); err != nil {
			_ = exec.Command("/sbin/umount", "-f", dir).Run()
			t.Errorf("unmount: %v %s", err, out)
		}
	}
	t.Cleanup(unmount)
	return unmount
}

// Another program of the same user mounts its own disk over the folder
// with the checked copies while the guest reads its kernel, and takes it
// away again. Afterwards nothing in the folder differs. The key is still
// not sent.
func TestDiskMountedOverTheCopiesAndTakenAway(t *testing.T) {
	dev := otherDisk(t)
	fx := newBootFixture(t)
	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if err := s.confirm(); err != nil {
		t.Fatalf("before the mount: %v", err)
	}

	unmount := mountOver(t, dev, s.dir)
	got, err := os.ReadFile(s.Kernel)
	if err != nil || string(got) == "the kernel" {
		t.Fatalf("the mount did not cover the copies: %q, %v", got, err)
	}
	// While it is there the start is refused outright.
	if err := s.confirm(); err == nil || errors.Is(err, errRestage) {
		t.Fatalf("with the other disk mounted: %v", err)
	}
	unmount()

	// Everything looks as it did.
	if got, err := os.ReadFile(s.Kernel); err != nil || string(got) != "the kernel" {
		t.Fatalf("after the unmount: %q, %v", got, err)
	}
	for _, sf := range s.files {
		if now, _, err := look(sf.f); err != nil || now != sf.seen {
			t.Fatalf("the copy itself changed: %v", err)
		}
	}
	err = s.confirm()
	if err == nil {
		t.Fatal("a disk was mounted over the boot files and taken away, and the key would have been sent")
	}
	if !errors.Is(err, errRestage) {
		t.Fatalf("the start is not done again: %v", err)
	}
	// It stays refused for these copies.
	if err := s.confirm(); !errors.Is(err, errRestage) {
		t.Fatalf("second look: %v", err)
	}
}

// A disk mounted before the start, over the folder the copies go into,
// would hold them. The copies are not made there.
func TestCopiesAreNotMadeOnADiskThisUserMounted(t *testing.T) {
	if _, err := exec.LookPath("hdiutil"); err != nil {
		t.Skip("no hdiutil:", err)
	}
	fx := newBootFixture(t)
	// Writable, so the folder for the copies can be made on it at all.
	dir := t.TempDir()
	rw := filepath.Join(dir, "rw.dmg")
	if out, err := exec.Command("hdiutil", "create", "-quiet", "-size", "8m", "-fs", "HFS+", "-layout", "NONE", rw).CombinedOutput(); err != nil {
		t.Skipf("cannot make a disk image here: %v %s", err, out)
	}
	out, err := exec.Command("hdiutil", "attach", "-nomount", rw).Output()
	if err != nil {
		t.Skipf("cannot attach a disk image here: %v", err)
	}
	f := strings.Fields(string(out))
	if len(f) == 0 || !strings.HasPrefix(f[0], "/dev/disk") {
		t.Skipf("no device: %s", out)
	}
	rwDev := f[0]
	t.Cleanup(func() { _ = exec.Command("hdiutil", "detach", "-quiet", "-force", rwDev).Run() })

	if out, err := exec.Command("/sbin/mount", "-t", "hfs", "-o", "nobrowse", rwDev, fx.base).CombinedOutput(); err != nil {
		t.Skipf("cannot mount here: %v %s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("/sbin/umount", "-f", fx.base).Run() })

	s, err := stageImages(fx.src, fx.pins, fx.base)
	if err == nil {
		s.close()
		t.Fatal("the copies were made on a disk another program controls")
	}
	if errors.Is(err, errRestage) {
		t.Fatalf("refused as something to try again: %v", err)
	}
	t.Log(err)
}

func TestMountWatchSeesNothingOnAQuietSystem(t *testing.T) {
	w, err := watchMounts()
	if err != nil {
		t.Fatal(err)
	}
	defer w.close()
	if changed, err := w.changed(); err != nil || changed {
		t.Skipf("a disk was mounted just now, or: %v", err)
	}
}

func TestWithin(t *testing.T) {
	for _, tc := range []struct {
		path, dir string
		want      bool
	}{
		{"/a/b", "/a/b", true},
		{"/a/b/c", "/a/b", true},
		{"/a/bc", "/a/b", false},
		{"/a", "/a/b", false},
	} {
		if got := within(tc.path, tc.dir); got != tc.want {
			t.Errorf("within(%q, %q) = %v", tc.path, tc.dir, got)
		}
	}
	if got := dataVolume("/System/Volumes/Data/private/var/x"); got != "/private/var/x" {
		t.Fatal(got)
	}
}
