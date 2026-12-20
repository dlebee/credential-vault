package agent

import (
	"context"
	"errors"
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
