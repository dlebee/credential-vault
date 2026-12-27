package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Unlocker opens the vault's encrypted disk.
//
// key is valid only until Unlock returns. An implementation that keeps the
// key must copy it during the call. The caller zeroes its buffer afterwards.
type Unlocker interface {
	Unlock(ctx context.Context, key []byte) error
}

// NewDiskUnlocker is an Unlocker that is also told what the host says about
// the vault: isNew is true from the start that made the vault's disk until
// a first unlock has finished. Only then may a disk be formatted. The
// agent calls UnlockDisk instead of Unlock when the Unlocker has it.
type NewDiskUnlocker interface {
	UnlockDisk(ctx context.Context, key []byte, isNew bool) error
}

// LUKS opens a LUKS2 volume with cryptsetup and mounts it.
// On Linux, Unlock runs cryptsetup. On other systems it returns an error
// after checking the configuration.
type LUKS struct {
	// Device is the block device, such as /dev/vda.
	Device string
	// Name is the device-mapper name, such as cvdata.
	// It is a single token: letters, digits, '.', '_' or '-'.
	Name string
	// MountPoint is where the opened volume is mounted, such as /root.
	MountPoint string
	// Cryptsetup is the cryptsetup binary. Empty means "cryptsetup".
	Cryptsetup string
	// Mount is the mount binary. Empty means "mount".
	Mount string
	// Header, when set, is a file holding the volume's LUKS2 header, and
	// the volume is opened with it instead of the header on Device
	// (cryptsetup --header): the caller has checked that copy.
	Header string
	// Check, when set, runs after the volume is opened and before it is
	// mounted. An error closes the mapping and fails the unlock.
	Check func(ctx context.Context) error
}

// Unlock checks the configuration and opens the volume.
func (l LUKS) Unlock(ctx context.Context, key []byte) error {
	if ctx == nil {
		return errors.New("luks: nil context")
	}
	if len(key) == 0 {
		return errors.New("luks: empty key")
	}
	if len(key) > 4096 {
		return errors.New("luks: key is too long")
	}
	if err := l.validate(); err != nil {
		return err
	}
	return l.open(ctx, key)
}

func (l LUKS) validate() error {
	if !filepath.IsAbs(l.Device) || strings.ContainsAny(l.Device, "\x00\r\n \t") {
		return errors.New("luks: device must be an absolute path")
	}
	if !validMapperName(l.Name) {
		return errors.New("luks: name must be a device-mapper name")
	}
	if !filepath.IsAbs(l.MountPoint) || strings.ContainsAny(l.MountPoint, "\x00\r\n \t") {
		return errors.New("luks: mount point must be an absolute path")
	}
	if l.Cryptsetup != "" {
		if strings.ContainsAny(l.Cryptsetup, "\x00\r\n \t") || strings.Contains(l.Cryptsetup, "..") {
			return errors.New("luks: cryptsetup path is invalid")
		}
	}
	if l.Mount != "" {
		if strings.ContainsAny(l.Mount, "\x00\r\n \t") || strings.Contains(l.Mount, "..") {
			return errors.New("luks: mount path is invalid")
		}
	}
	if l.Header != "" {
		if !filepath.IsAbs(l.Header) || strings.ContainsAny(l.Header, "\x00\r\n \t") || strings.Contains(l.Header, "..") {
			return errors.New("luks: header must be an absolute path")
		}
	}
	return nil
}

func validMapperName(s string) bool {
	if len(s) < 1 || len(s) > 64 {
		return false
	}
	if s[0] == '-' || s[0] == '.' {
		return false
	}
	if s == "." || s == ".." {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c >= 'A' && c <= 'Z':
		case c >= '0' && c <= '9':
		case c == '-' || c == '_' || c == '.':
		default:
			return false
		}
	}
	return true
}

func cryptsetupBin(path string) string {
	if path == "" {
		return "cryptsetup"
	}
	return path
}

// openArgs is the cryptsetup command line that opens the volume.
func (l LUKS) openArgs() []string {
	args := []string{"luksOpen", "--batch-mode", "--key-file=-"}
	if l.Header != "" {
		args = append(args, "--header", l.Header)
	}
	return append(args, l.Device, l.Name)
}

// openAndMount opens the volume with cryptsetup, runs Check, and mounts
// it. A failed check or mount closes the mapping again.
func (l LUKS) openAndMount(ctx context.Context, key []byte) error {
	bin := cryptsetupBin(l.Cryptsetup)
	cmd := exec.CommandContext(ctx, bin, l.openArgs()...)
	cmd.Stdin = bytes.NewReader(key)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("luks open %s: %w: %s", l.Device, err, clipOutput(out.Bytes()))
	}
	// Nothing is mounted from a mapping the caller's check refuses.
	if l.Check != nil {
		if err := l.Check(ctx); err != nil {
			l.closeMapping(bin)
			return err
		}
	}
	if err := os.MkdirAll(l.MountPoint, 0o700); err != nil {
		l.closeMapping(bin)
		return fmt.Errorf("luks: mount point: %w", err)
	}
	mountBin := l.Mount
	if mountBin == "" {
		mountBin = "mount"
	}
	mount := exec.CommandContext(ctx, mountBin, "-o", "nosuid,nodev", "/dev/mapper/"+l.Name, l.MountPoint)
	out.Reset()
	mount.Stdout = &out
	mount.Stderr = &out
	if err := mount.Run(); err != nil {
		l.closeMapping(bin)
		return fmt.Errorf("luks mount %s: %w: %s", l.MountPoint, err, clipOutput(out.Bytes()))
	}
	return nil
}

func (l LUKS) closeMapping(bin string) {
	cmd := exec.CommandContext(context.Background(), bin, "luksClose", l.Name)
	_ = cmd.Run()
}

func clipOutput(b []byte) string {
	s := strings.ReplaceAll(string(b), "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.TrimSpace(s)
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}
