package vz

import (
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
// a smaller one (such as the empty file the engine makes) to size.
func ensureDisk(path string, size int64) error {
	if path == "" {
		return fmt.Errorf("vz: disk path is empty")
	}
	if size < 1<<20 {
		return fmt.Errorf("vz: disk size %d is too small", size)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	st, err := os.Stat(path)
	if err == nil {
		if st.IsDir() {
			return fmt.Errorf("vz: disk path is a directory")
		}
		if st.Size() >= size {
			return nil
		}
		// The engine creates an empty placeholder when the vault is made.
		// Grow it (sparse: no real space is used until written). A disk
		// is never shrunk.
		f, err := os.OpenFile(path, os.O_WRONLY, 0)
		if err != nil {
			return err
		}
		err = f.Truncate(size)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		return err
	}
	if !os.IsNotExist(err) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		if os.IsExist(err) {
			return nil
		}
		return err
	}
	err = f.Truncate(size)
	cerr := f.Close()
	if err != nil {
		_ = os.Remove(path)
		return err
	}
	return cerr
}

func consolePath(cfg Config, vault, diskPath string) string {
	dir := cfg.LogDir
	if dir == "" {
		dir = filepath.Dir(diskPath)
	}
	return filepath.Join(dir, vault+".console.log")
}
