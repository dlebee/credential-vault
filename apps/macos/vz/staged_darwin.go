//go:build darwin

package vz

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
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
//     path itself cannot be pointed somewhere else and back.

const stagePrefix = "cv-boot-"

// stagedImages is the checked copy of the boot files for one start.
type stagedImages struct {
	Kernel string
	Initrd string

	dir     string
	dirFile *os.File
	dirSeen seen
	files   []*stagedFile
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
	dir, err := os.MkdirTemp(base, stagePrefix)
	if err != nil {
		return nil, err
	}
	s := &stagedImages{dir: dir}
	ok := false
	defer func() {
		if !ok {
			s.close()
		}
	}()
	for _, from := range []string{src.Kernel, src.Initrd} {
		sf, err := stageFile(from, dir, pins)
		if err != nil {
			return nil, err
		}
		s.files = append(s.files, sf)
	}
	s.Kernel, s.Initrd = s.files[0].path, s.files[1].path
	s.dirFile, err = os.Open(dir)
	if err != nil {
		return nil, err
	}
	var st syscall.Stat_t
	if s.dirSeen, st, err = look(s.dirFile); err != nil {
		return nil, err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFDIR || st.Uid != uint32(os.Geteuid()) || st.Mode&0o077 != 0 {
		return nil, errors.New("the folder for the boot files is not private")
	}
	ok = true
	return s, nil
}

func stageFile(from, dir string, pins bootsum.Pins) (*stagedFile, error) {
	name := filepath.Base(from)
	path := filepath.Join(dir, name)
	in := path + ".in"
	if err := unix.Clonefile(from, in, 0); err != nil {
		if err := copyFile(from, in); err != nil {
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
	for try := 0; ; try++ {
		if err := unix.Clonefile(in, path, unix.CLONE_NOFOLLOW); err != nil {
			return nil, fmt.Errorf("%s: this disk cannot make a checked copy: %w", name, err)
		}
		born := time.Now()
		var err error
		if f, err = os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		var st syscall.Stat_t
		if was, st, err = look(f); err != nil {
			f.Close()
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Mode&0o7777 != 0o400 || st.Nlink != 1 || st.Uid != uint32(os.Geteuid()) {
			f.Close()
			return nil, fmt.Errorf("%s: the copy is not a private read-only file", name)
		}
		// Anything done to the copy after it was made (a mode change to
		// open it for writing) moved its change time past born.
		if !time.Unix(st.Ctimespec.Sec, st.Ctimespec.Nsec).After(born) {
			break
		}
		f.Close()
		_ = os.Remove(path)
		if try == 2 {
			return nil, fmt.Errorf("%s: the copy was touched while it was made", name)
		}
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	if err := pins.Check(name, [sha256.Size]byte(h.Sum(nil))); err != nil {
		f.Close()
		return nil, err
	}
	return &stagedFile{path: path, f: f, seen: was}, nil
}

func copyFile(from, to string) error {
	in, err := os.Open(from)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(to, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o400)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// confirm reports whether the copies are still exactly the files that
// were hashed, where they were.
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
