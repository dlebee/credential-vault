package vz

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// DefaultDiskBytes is the sparse disk size used when Config.DiskBytes
	// is zero. The previous app used the same 4 GiB.
	DefaultDiskBytes int64 = 4 << 30

	// DefaultConsoleMax is the most bytes kept in a per-vault console log.
	DefaultConsoleMax int64 = 1 << 20

	kernelCmdQuiet = "console=hvc0 quiet"
)

// Config is what New needs. Images is a directory that holds the kernel
// and initramfs built by apps/macos/images.
type Config struct {
	// Images is the directory with the kernel and initramfs.
	Images string
	// LogDir is where per-vault console logs are written. Empty uses the
	// directory of each vault's disk file.
	LogDir string
	// DiskBytes is the sparse size of a disk created because it was
	// missing. Zero means DefaultDiskBytes.
	DiskBytes int64
	// ConsoleMax caps a console log. Zero means DefaultConsoleMax.
	ConsoleMax int64
	// Arch is the guest CPU, "arm64" or "amd64". Empty uses runtime.GOARCH.
	Arch string
}

func (c Config) arch() string {
	if c.Arch != "" {
		return c.Arch
	}
	return runtime.GOARCH
}

func (c Config) diskBytes() int64 {
	if c.DiskBytes > 0 {
		return c.DiskBytes
	}
	return DefaultDiskBytes
}

func (c Config) consoleMax() int64 {
	if c.ConsoleMax > 0 {
		return c.ConsoleMax
	}
	return DefaultConsoleMax
}

// imageFiles are the kernel and initramfs paths inside an images directory.
type imageFiles struct {
	Kernel string
	Initrd string
}

func findImages(dir, arch string) (imageFiles, error) {
	if dir == "" {
		return imageFiles{}, fmt.Errorf("vz: images directory is empty")
	}
	candidates := []imageFiles{
		{Kernel: filepath.Join(dir, "Image"), Initrd: filepath.Join(dir, "initramfs.gz")},
		{Kernel: filepath.Join(dir, "vmlinuz"), Initrd: filepath.Join(dir, "initramfs.gz")},
		{Kernel: filepath.Join(dir, arch, "Image"), Initrd: filepath.Join(dir, arch, "initramfs.gz")},
		{Kernel: filepath.Join(dir, arch, "vmlinuz"), Initrd: filepath.Join(dir, arch, "initramfs.gz")},
	}
	for _, c := range candidates {
		if fileExists(c.Kernel) && fileExists(c.Initrd) {
			return c, nil
		}
	}
	return imageFiles{}, fmt.Errorf("vz: kernel or initramfs missing in %s", dir)
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir()
}

// kernelCmdline is the Linux command line. The disk key is never included.
func kernelCmdline(vault string) (string, error) {
	if err := checkVaultToken(vault); err != nil {
		return "", err
	}
	return kernelCmdQuiet + " cv.vault=" + vault, nil
}

func checkVaultToken(vault string) error {
	if vault == "" {
		return fmt.Errorf("vz: vault name is empty")
	}
	if strings.ContainsAny(vault, " \t\n\r=") {
		return fmt.Errorf("vz: vault name is not a command-line token")
	}
	if vault[0] < 'a' || vault[0] > 'z' {
		return fmt.Errorf("vz: vault name is not a command-line token")
	}
	for i := 0; i < len(vault); i++ {
		c := vault[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return fmt.Errorf("vz: vault name is not a command-line token")
	}
	return nil
}

// ensureDisk creates a sparse disk at path when it is missing, and grows
// a smaller one (such as the empty file the engine makes) to size. isNew is
// true until the guest has unlocked the disk once (see newMarkPath). A used
// disk that is gone or empty is errDiskGone, and no file is made in its
// place.
func ensureDisk(path string, size int64) (isNew bool, err error) {
	if path == "" {
		return false, fmt.Errorf("vz: disk path is empty")
	}
	if size < 1<<20 {
		return false, fmt.Errorf("vz: disk size %d is too small", size)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return false, err
	}
	used, err := marked(usedMarkPath(path))
	if err != nil {
		return false, err
	}
	st, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return false, err
	}
	missing := err != nil
	if !missing {
		if st.IsDir() {
			return false, fmt.Errorf("vz: disk path is a directory")
		}
		if !st.Mode().IsRegular() {
			return false, fmt.Errorf("vz: disk path is not a regular file")
		}
	}
	if missing || st.Size() == 0 {
		if used {
			return false, errDiskGone
		}
		// Before the disk is made or grows: a start that stops in between
		// must find a disk that is still new, not one that can never be
		// opened.
		if err := writeMark(newMarkPath(path)); err != nil {
			return false, err
		}
	}
	if missing {
		err = makeDisk(path, size)
	} else if st.Size() < size {
		err = growDisk(path, st.Size(), size)
	}
	if err != nil || used {
		return false, err
	}
	return marked(newMarkPath(path))
}

func makeDisk(path string, size int64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	err = f.Truncate(size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

// growDisk grows a disk that was seen with size was (sparse: no real space
// is used until written). A disk is never shrunk.
func growDisk(path string, was, size int64) error {
	f, err := openPlainFile(path, os.O_WRONLY, 0)
	if err != nil {
		return err
	}
	if now, serr := f.Stat(); serr != nil || now.Size() != was {
		_ = f.Close()
		return fmt.Errorf("vz: disk changed while it was being opened")
	}
	err = f.Truncate(size)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// newMarkPath is a file kept beside a disk from the start that makes it
// until its first unlock has finished. While it is there the guest is told
// the vault is new, and only then does the guest format a disk. A first
// unlock that was stopped half way is so finished by the next one, and a
// disk that has held data is never formatted because its header changed.
func newMarkPath(disk string) string { return disk + ".new" }

// usedMarkPath is a file kept beside a disk from its first unlock on. A
// disk that has it is never new again: without the mark, a deleted disk
// would be made again, empty, and nobody told.
func usedMarkPath(disk string) string { return disk + ".used" }

// errDiskGone is a used vault's disk that is missing or empty.
var errDiskGone = errors.New("this vault's disk file is missing or empty, so the vault stays locked instead of starting over with an empty disk; put the file back, or destroy the vault and create it again")

func writeMark(path string) error {
	f, err := openPlainFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	return f.Close()
}

func marked(path string) (bool, error) {
	_, err := os.Lstat(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	return err == nil, err
}

// noteUsedDisk marks a disk the guest has unlocked as used. The used mark
// comes first: a stop between the two leaves both, and used wins.
func noteUsedDisk(disk string) error {
	if err := writeMark(usedMarkPath(disk)); err != nil {
		return err
	}
	if err := os.Remove(newMarkPath(disk)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

func consolePath(cfg Config, vault, diskPath string) string {
	dir := cfg.LogDir
	if dir == "" {
		dir = filepath.Dir(diskPath)
	}
	return filepath.Join(dir, vault+".console.log")
}
