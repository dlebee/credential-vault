//go:build darwin

package vz

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	"github.com/dlebee/credential-vault/apps/bootsum"
)

// A packaged app checks the kernel and initramfs against the digests it
// was built with before it boots them. Virtualization.framework takes
// paths, not bytes, and every folder this user can write is open to any
// other program of this user, so the check has to hold until the guest
// has read the files:
//
//   - Each file is copied (copy-on-write) into a private folder as a new
//     file that is read-only from the moment it exists. Nothing can open
//     it for writing without first changing its mode.
//   - That copy is hashed through an open descriptor and compared.
//   - Once the guest agent answers (the files have been read by then) and
//     before the disk key is sent, the copies and their folder are looked
//     at again: same file, same change time. Changing a file's content or
//     mode, renaming it or replacing it moves the change time, which
//     no program can set back.
//   - The folder sits where every folder above it belongs to root, so the
//     path itself cannot be pointed somewhere else and back, and on a
//     filesystem the system mounted, not this user.
//   - A filesystem mounted over the folder and taken away again leaves no
//     trace in it. So every mount and unmount on the system is watched
//     from before the folder exists, and the key is not sent when there
//     was one: the start is done again (see errRestage).
//
// What this does not close: the copy's change time is first read a few
// microseconds after the copy is made (see cloneAndLook). A program that
// gets a writable mapping of the copy inside that gap can change its
// content later without moving any time stamp. The gap is measured and a
// long one makes the copy again, which leaves an attacker some tens of
// microseconds it cannot stretch, not none.

const stagePrefix = "cv-boot-"

// stagedImages is the checked copy of the boot files for one start.
type stagedImages struct {
	Kernel string
	Initrd string

	dir     string
	dirFile *os.File
	dirSeen seen
	files   []*stagedFile
	mounts  *mountWatch
	conts   uint64
}

type stagedFile struct {
	path string
	f    *os.File
	seen seen
}

// seen is what must not move between the check and the key.
type seen struct {
	dev   int32
	ino   uint64
	mode  uint16
	nlink uint16
	size  int64
	ctime syscall.Timespec
}

func look(f *os.File) (seen, syscall.Stat_t, error) {
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		return seen{}, st, err
	}
	return seen{dev: st.Dev, ino: st.Ino, mode: st.Mode, nlink: st.Nlink, size: st.Size, ctime: st.Ctimespec}, st, nil
}

// stageImages copies src into a new private folder under base and checks
// each copy against pins. The caller confirms before it sends the disk
// key, and closes when the guest has started.
func stageImages(src imageFiles, pins bootsum.Pins, base string) (*stagedImages, error) {
	// Both watches start before the folder exists: nothing done to it
	// can come before them.
	conts := continues()
	mounts, err := watchMounts()
	if err != nil {
		return nil, err
	}
	dir, err := os.MkdirTemp(base, stagePrefix)
	if err != nil {
		mounts.close()
		return nil, err
	}
	s := &stagedImages{dir: dir, mounts: mounts, conts: conts}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	s.dirFile, err = openDir(dir)
	if err != nil {
		return nil, err
	}
	if err := onSystemVolume(s.dirFile, dir, base); err != nil {
		return nil, err
	}
	for _, from := range []string{src.Kernel, src.Initrd} {
		sf, err := stageFile(from, dir, pins)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, sf)
	}
	s.Kernel, s.Initrd = s.files[0].path, s.files[1].path
	var st syscall.Stat_t
	if s.dirSeen, st, err = look(s.dirFile); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return nil, errors.New("the folder for the boot files is not private")
	}
	for _, sf := range s.files {
		if sf.seen.dev != s.dirSeen.dev {
			return nil, errors.New("the boot files are not on the disk their folder is on")
		}
	}
	ok = true
	return s, nil
}

// maxImageBytes is the largest boot file that is copied and hashed. The
// real ones are tens of megabytes.
const maxImageBytes = 1 << 30

// A copy is made again when making it and reading its change time took
// longer than birthGap, at most birthTries times with birthPause in
// between. On a quiet Mac the three calls take well under a tenth of
// that. While other programs keep the disk busy most tries take a few
// milliseconds and about one in seven is quick enough (measured), hence
// the many tries: a start is not refused because a backup is running.
// All three are variables for the tests.
var (
	birthGap   = time.Millisecond
	birthTries = 300
	birthPause = time.Millisecond
)

// afterClone, when set by a test, runs between the making of a copy and
// the first look at it.
var afterClone func(path string)

func stageFile(from, dir string, pins bootsum.Pins) (*stagedFile, error) {
	name := filepath.Base(from)
	path := filepath.Join(dir, name)
	in := path + ".in"
	if err := unix.Clonefile(from, in, 0); err != nil {
		if err := copyFile(from, in, maxImageBytes); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	defer os.Remove(in)
	// The first copy carries the source's mode, and may have been opened
	// by others. The second is born read-only with whatever the first
	// holds at that moment, and is the one that is hashed.
	if err := unix.Fchmodat(unix.AT_FDCWD, in, 0o400, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	var f *os.File
	var was seen
	for try := 1; ; try++ {
		var st syscall.Stat_t
		var gap time.Duration
		var err error
		if f, was, st, gap, err = cloneAndLook(in, path); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o7777 != 0o400 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
			f.Close()
			return nil, fmt.Errorf("%s: the copy is not a private read-only file", name)
		}
		if st.Size > maxImageBytes {
			f.Close()
			return nil, fmt.Errorf("%s: too large to be a boot file", name)
		}
		if gap <= birthGap {
			break
		}
		// Too long between the copy and the look at it: the app was
		// stopped or kept waiting, and the copy may have been opened for
		// writing and closed again in that time. Make another.
		f.Close()
		_ = os.Remove(path)
		if try >= birthTries {
			return nil, fmt.Errorf("%s: the copy could not be made without a pause (this Mac is very busy, or another program is holding the app up): try again", name)
		}
		time.Sleep(birthPause)
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, maxImageBytes+1)); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := pins.Check(name, [sha256.Size]byte(h.Sum(nil))); err != nil {
		f.Close()
		return nil, err
	}
	return &stagedFile{path: path, f: f, seen: was}, nil
}

// cloneAndLook makes the read-only copy at path, opens it and reads what
// later checks compare against, above all its change time. gap is how
// long that took on a clock that keeps running while the process is
// stopped.
//
// The change time read here is the copy's birth as far as anyone can
// later tell: a mode change made after this look moves it and is seen,
// one made before it is not. So the look has to follow the copy at once.
// The thread is not handed to other work in between, and a gap longer
// than a clone, an open and a stat take is treated by the caller as a
// copy that may have been touched. That narrows the unseen time to what
// the three calls take, some tens of microseconds; it is not zero, and a
// program that wins it holds a writable mapping no later check sees.
func cloneAndLook(in, path string) (f *os.File, was seen, st syscall.Stat_t, gap time.Duration, err error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	start := time.Now()
	if err = unix.Clonefile(in, path, unix.CLONE_NOFOLLOW); err != nil {
		return nil, was, st, 0, fmt.Errorf("this disk cannot make a checked copy: %w", err)
	}
	if afterClone != nil {
		afterClone(path)
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		_ = os.Remove(path)
		return nil, was, st, 0, err
	}
	err = syscall.Fstat(fd, &st)
	gap = time.Since(start)
	if err != nil {
		_ = unix.Close(fd)
		_ = os.Remove(path)
		return nil, was, st, 0, err
	}
	was = seen{dev: st.Dev, ino: st.Ino, mode: st.Mode, nlink: st.Nlink, size: st.Size, ctime: st.Ctimespec}
	return os.NewFile(uintptr(fd), path), was, st, gap, nil
}

// copyFile is for a source that cannot be cloned (another disk). The
// source is in a folder other programs can write: it is not waited for
// when it is a pipe, not followed when it is a link, and read up to max.
func copyFile(from, to string, max int64) error {
	fd, err := unix.Open(from, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	in := os.NewFile(uintptr(fd), from)
	defer in.Close()
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return errors.New("not a regular file")
	}
	if st.Size > max {
		return errors.New("too large to be a boot file")
	}
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, max+1))
	if err == nil && n > max {
		err = errors.New("too large to be a boot file")
	}
	if err != nil {
		out.Close()
		_ = os.Remove(to)
		return err
	}
	return out.Close()
}

// openDir opens a folder, and only a folder.
func openDir(path string) (*os.File, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), path), nil
}

// confirm reports whether the copies are still exactly the files that
// were hashed, where they were, and whether the path to them led there
// the whole time. An error that is errRestage means the start has to be
// done again; any other means something was changed.
func (s *stagedImages) confirm() error {
	if s == nil {
		return nil
	}
	for _, sf := range s.files {
		now, _, err := look(sf.f)
		if err != nil {
			return err
		}
		if now != sf.seen {
			return fmt.Errorf("%s changed while the vault was starting", filepath.Base(sf.path))
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(sf.path, &st); err != nil || st.Dev != now.dev || st.Ino != now.ino {
			return fmt.Errorf("%s was replaced while the vault was starting", filepath.Base(sf.path))
		}
	}
	now, _, err := look(s.dirFile)
	if err != nil {
		return err
	}
	var st syscall.Stat_t
	if now != s.dirSeen {
		return errors.New("the boot files' folder changed while the vault was starting")
	}
	if err := syscall.Lstat(s.dir, &st); err != nil || st.Dev != now.dev || st.Ino != now.ino {
		return errors.New("the boot files' folder was replaced while the vault was starting")
	}
	if at, err := mountedUnder(s.dir); err != nil {
		return err
	} else if at != "" {
		return fmt.Errorf("a disk is mounted at %s, over the boot files", at)
	}
	// Last, what leaves no trace in the files: a filesystem that was
	// mounted over them for a while, or the app held still.
	changed, err := s.mounts.changed()
	if err != nil {
		return err
	}
	if changed {
		return fmt.Errorf("a disk was mounted or unmounted while the vault was starting: %w", errRestage)
	}
	if continues() != s.conts {
		return fmt.Errorf("the app was stopped and continued while the vault was starting: %w", errRestage)
	}
	return nil
}

// close removes the copies. The guest has read them by then.
func (s *stagedImages) close() {
	if s == nil {
		return
	}
	for _, sf := range s.files {
		_ = sf.f.Close()
	}
	if s.dirFile != nil {
		_ = s.dirFile.Close()
	}
	s.mounts.close()
	_ = os.RemoveAll(s.dir)
}

// stageBase picks the folder the private copies go under: one of this
// user's own folders whose parents, all the way up, only root can change.
// The per-user folder macOS keeps the temporary folder in is such a place,
// and so is the home folder.
func stageBase() (string, error) {
	var tried []string
	uid := uint32(os.Geteuid())
	candidates := []string{filepath.Dir(filepath.Clean(os.TempDir()))}
	if home, err := os.UserHomeDir(); err == nil {
		candidates = append(candidates, home)
	}
	for _, dir := range candidates {
		real, err := filepath.EvalSymlinks(dir)
		if err != nil {
			continue
		}
		if err := heldPath(real, uid, lstatOwner); err != nil {
			tried = append(tried, err.Error())
			continue
		}
		sweepStaged(real)
		return real, nil
	}
	return "", fmt.Errorf("no folder for the boot files that other programs cannot move (%s)", strings.Join(tried, "; "))
}

type owner struct {
	uid  uint32
	mode uint32 // permission bits
	dir  bool
}

func lstatOwner(path string) (owner, error) {
	var st syscall.Stat_t
	if err := syscall.Lstat(path, &st); err != nil {
		return owner{}, err
	}
	return owner{uid: st.Uid, mode: uint32(st.Mode) & 0o7777, dir: st.Mode&syscall.S_IFMT == syscall.S_IFDIR}, nil
}

// heldPath reports whether dir (absolute, no symlinks) is this user's own
// folder and every folder above it is root's and writable by root alone.
// Then no program of this user can rename or replace any part of the path.
func heldPath(dir string, uid uint32, lstat func(string) (owner, error)) error {
	if !filepath.IsAbs(dir) || dir == "/" {
		return fmt.Errorf("%s is not a folder of this user", dir)
	}
	o, err := lstat(dir)
	if err != nil {
		return err
	}
	if !o.dir || o.uid != uid || o.mode&0o022 != 0 {
		return fmt.Errorf("%s is not this user's alone", dir)
	}
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		o, err := lstat(p)
		if err != nil {
			return err
		}
		if !o.dir || o.uid != 0 || o.mode&0o022 != 0 {
			return fmt.Errorf("%s can be changed by others than root", p)
		}
		if p == "/" {
			return nil
		}
	}
}

// sweepStaged removes copies a start that crashed left behind.
func sweepStaged(base string) {
	ents, err := os.ReadDir(base)
	if err != nil {
		return
	}
	for _, e := range ents {
		if !e.IsDir() || !strings.HasPrefix(e.Name(), stagePrefix) {
			continue
		}
		if info, err := e.Info(); err == nil && time.Since(info.ModTime()) > 10*time.Minute {
			_ = os.RemoveAll(filepath.Join(base, e.Name()))
		}
	}
}
