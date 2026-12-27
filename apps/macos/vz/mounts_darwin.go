//go:build darwin

package vz

import (
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"

	"golang.org/x/sys/unix"
)

// errRestage marks a start that must be done again from the copies on:
// something happened that the checks cannot tell from an attack, and that
// is most often harmless (a USB disk plugged in, a backup disk mounted).
var errRestage = errors.New("try again")

// A user may mount a filesystem over any folder they own, and take it
// away again. While it is there, a path under the folder leads into the
// mounted filesystem; once it is gone, every file, folder and time stamp
// underneath is exactly as before. The copies of the boot files live in
// such a folder, so a mount over it cannot be found afterwards by looking
// at the folder. What can be known is that a mount or unmount happened at
// all: the kernel keeps that for a registered listener also while this
// process is stopped or starved.

// mountWatch remembers whether any filesystem was mounted or unmounted
// anywhere on the system since it was made.
type mountWatch struct {
	mu   sync.Mutex
	kq   int
	seen bool
}

func watchMounts() (*mountWatch, error) {
	kq, err := unix.Kqueue()
	if err != nil {
		return nil, fmt.Errorf("mount watch: %w", err)
	}
	unix.CloseOnExec(kq)
	// The kernel adds every filesystem event to the registration and
	// keeps it there until it is read.
	reg := []unix.Kevent_t{{Filter: unix.EVFILT_FS, Flags: unix.EV_ADD | unix.EV_CLEAR}}
	if _, err := unix.Kevent(kq, reg, nil, &unix.Timespec{}); err != nil {
		_ = unix.Close(kq)
		return nil, fmt.Errorf("mount watch: %w", err)
	}
	return &mountWatch{kq: kq}, nil
}

// changed reports whether a mount or unmount happened since the watch
// was made. Once true it stays true.
func (w *mountWatch) changed() (bool, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen {
		return true, nil
	}
	if w.kq < 0 {
		return true, errors.New("mount watch: closed")
	}
	ev := make([]unix.Kevent_t, 1)
	for {
		n, err := unix.Kevent(w.kq, nil, ev, &unix.Timespec{})
		if err == unix.EINTR {
			continue
		}
		if err != nil {
			return true, fmt.Errorf("mount watch: %w", err)
		}
		if n == 0 {
			return false, nil
		}
		// The same listener also hears of a full disk or a file server
		// that stopped answering, which move no path. Reading took
		// those away; look again for what came since.
		if ev[0].Fflags&mountEvents != 0 {
			w.seen = true
			return true, nil
		}
	}
}

// The kernel's names for what happened to a filesystem (sys/mount.h):
// mounted, unmounted, gone for good (a forced unmount), and mounted
// again with other options.
const (
	vqMount   = 0x0008
	vqUnmount = 0x0010
	vqDead    = 0x0020
	vqUpdate  = 0x0100

	mountEvents = vqMount | vqUnmount | vqDead | vqUpdate
)

func (w *mountWatch) close() {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.kq >= 0 {
		_ = unix.Close(w.kq)
		w.kq = -1
	}
}

func fsName(b []byte) string {
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return string(b)
}

// onSystemVolume reports whether the open folder dir (at path, under
// base) is on a filesystem that this user did not mount: one mounted by
// the system at a place this user does not own. A filesystem a user
// mounted over base before the watch existed would otherwise hold the
// copies, and its owner can write to the device underneath without
// touching any file.
func onSystemVolume(dir *os.File, path, base string) error {
	var fs unix.Statfs_t
	if err := unix.Fstatfs(int(dir.Fd()), &fs); err != nil {
		return err
	}
	uid := uint32(os.Geteuid())
	at := fsName(fs.Mntonname[:])
	if uid != 0 && fs.Owner == uid {
		return fmt.Errorf("the boot files' folder is on a disk this user mounted at %s", at)
	}
	for _, p := range []string{path, base} {
		if real, err := filepath.EvalSymlinks(p); err == nil {
			p = real
		}
		if within(at, p) || within(dataVolume(at), p) {
			return fmt.Errorf("a disk is mounted at %s, over the boot files' folder", at)
		}
	}
	var st syscall.Stat_t
	if err := syscall.Lstat(at, &st); err != nil {
		return err
	}
	if uid != 0 && st.Uid == uid {
		return fmt.Errorf("the boot files' folder is on a disk mounted in this user's own folder %s", at)
	}
	return nil
}

// mountedUnder returns the mount point of a filesystem mounted at dir or
// below it, or "" when there is none.
func mountedUnder(dir string) (string, error) {
	if real, err := filepath.EvalSymlinks(dir); err == nil {
		dir = real
	}
	for {
		n, err := unix.Getfsstat(nil, unix.MNT_NOWAIT)
		if err != nil {
			return "", err
		}
		list := make([]unix.Statfs_t, n+8)
		n, err = unix.Getfsstat(list, unix.MNT_NOWAIT)
		if err != nil {
			return "", err
		}
		if n == len(list) {
			continue // the table grew past the room: read it again
		}
		for i := range list[:n] {
			at := fsName(list[i].Mntonname[:])
			if within(at, dir) || within(dataVolume(at), dir) {
				return at, nil
			}
		}
		return "", nil
	}
}

// within reports whether path is dir or something below it.
func within(path, dir string) bool {
	return path == dir || strings.HasPrefix(path, strings.TrimSuffix(dir, "/")+"/")
}

// dataVolume gives the usual name of a path the kernel reported under the
// data volume's own mount point.
func dataVolume(path string) string {
	const data = "/System/Volumes/Data"
	if rest, ok := strings.CutPrefix(path, data+"/"); ok {
		return "/" + rest
	}
	return path
}

// A process that was stopped and continued gets SIGCONT. Stopping this
// app at a chosen moment is how another program of the same user makes
// room for itself between two of the checks, so a start during which the
// app was continued is done again.
var (
	contOnce  sync.Once
	contCount atomic.Uint64
)

func continues() uint64 {
	contOnce.Do(func() {
		ch := make(chan os.Signal, 8)
		signal.Notify(ch, syscall.SIGCONT)
		go func() {
			for range ch {
				contCount.Add(1)
			}
		}()
	})
	return contCount.Load()
}
