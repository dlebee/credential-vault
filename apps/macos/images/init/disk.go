//go:build linux

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sync"
	"syscall"

	"github.com/dlebee/credential-vault/guest/agent"
)

const (
	diskDevice  = "/dev/vda"
	mapperName  = "cvdata"
	mountPoint  = "/root"
	toolsDir    = "/root/.cv/tools"
	daemonsDir  = "/root/.cv/daemons"
	runtimesDir = "/root/.cv/runtimes"
	dataDir     = "/root/.cv/data"
)

// Helpers are started by their full path: the vault's own tools folder is
// on the disk and never decides what init runs.
const (
	cryptsetupBin = "/sbin/cryptsetup"
	mke2fsBin     = "/sbin/mke2fs"
	mountBin      = "/bin/mount"
	// headerDir holds the checked copy of the LUKS2 header the disk is
	// opened with. It is in memory (/run) and only for the unlock.
	headerDir = "/run/cvdisk"
)

// vaultDisk formats a new vault's disk as LUKS2 on first unlock, then
// opens it through the agent's LUKS implementation. A later unlock of an
// already mounted disk succeeds so the engine can send the same key again.
type vaultDisk struct {
	mu     sync.Mutex
	opened bool
}

// Unlock opens the disk of a vault that is not new.
func (d *vaultDisk) Unlock(ctx context.Context, key []byte) error {
	return d.UnlockDisk(ctx, key, false)
}

// UnlockDisk opens the disk. isNew is the host saying this vault has not
// finished a first unlock yet: only then is a disk formatted.
func (d *vaultDisk) UnlockDisk(ctx context.Context, key []byte, isNew bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.opened {
		return nil
	}
	if err := os.MkdirAll(headerDir, 0o700); err != nil {
		return fmt.Errorf("disk: %w", err)
	}
	defer os.RemoveAll(headerDir)
	hdr, err := prepareDisk(ctx, key, isNew)
	if err != nil {
		return err
	}
	luks := agent.LUKS{
		Device:     diskDevice,
		Name:       mapperName,
		MountPoint: mountPoint,
		Cryptsetup: cryptsetupBin,
		Mount:      mountBin,
		Header:     hdr.path,
		Check:      hdr.checkMapping,
	}
	if err := luks.Unlock(ctx, key); err != nil {
		return err
	}
	for _, dir := range []string{toolsDir, daemonsDir, runtimesDir, dataDir} {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return fmt.Errorf("disk: %s: %w", dir, err)
		}
	}
	d.opened = true
	if err := installCVExec(); err != nil {
		return err
	}
	say("disk unlocked")
	return nil
}

// installCVExec copies /init to /run/cv/cvexec. A hard link cannot cross
// from the initramfs onto the /run tmpfs, and a symlink to /init would
// break inside the runtime chroot, which does not bind /init.
func installCVExec() error {
	if err := os.MkdirAll("/run/cv", 0o755); err != nil {
		return err
	}
	in, err := os.Open("/init")
	if err != nil {
		return fmt.Errorf("cvexec: %w", err)
	}
	defer in.Close()
	_ = os.Remove("/run/cv/cvexec")
	out, err := os.OpenFile("/run/cv/cvexec", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
	if err != nil {
		return fmt.Errorf("cvexec: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return fmt.Errorf("cvexec: %w", err)
	}
	if err := out.Close(); err != nil {
		return fmt.Errorf("cvexec: %w", err)
	}
	return nil
}

// checkedHeader is the disk's header after every check, and the copy of
// it the disk is opened with.
type checkedHeader struct {
	path   string
	layout luksLayout
}

// loadHeader reads the disk's header, judges it, and writes the copy
// cryptsetup will use. The disk is read once: what was judged is what is
// used, whatever happens to the disk image meanwhile.
func loadHeader() (*checkedHeader, bool, error) {
	f, err := os.Open(diskDevice)
	if err != nil {
		return nil, false, fmt.Errorf("disk: %w", err)
	}
	defer f.Close()
	h, err := readVaultHeader(f)
	if err != nil {
		return nil, false, err
	}
	path := headerDir + "/header"
	_ = os.Remove(path)
	out, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, false, fmt.Errorf("disk: %w", err)
	}
	err = h.detached(f, out)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return nil, false, fmt.Errorf("disk: header copy: %w", err)
	}
	return &checkedHeader{path: path, layout: h.layout}, h.ready, nil
}

// checkMapping asks the kernel what the opened mapping is and refuses
// anything but the vault's cipher over the vault's disk.
func (h *checkedHeader) checkMapping(context.Context) error {
	dev, size, err := diskIdentity(diskDevice)
	if err != nil {
		return fmt.Errorf("disk: %w", err)
	}
	table, err := readDMTable(mapperName)
	if err != nil {
		return fmt.Errorf("disk: %w", err)
	}
	if err := checkMapping(table, wantMapping{
		device:     dev,
		keyBytes:   h.layout.keyBytes,
		sectorSize: h.layout.sectorSize,
		dataOffset: h.layout.dataOffset,
		diskBytes:  size,
	}); err != nil {
		return fmt.Errorf("disk: the opened disk is refused: %w", err)
	}
	return nil
}

func (h *checkedHeader) open(ctx context.Context, key []byte) error {
	if err := cryptsetup(ctx, key, "luksOpen", "--batch-mode", "--key-file=-", "--header", h.path, diskDevice, mapperName); err != nil {
		return err
	}
	if err := h.checkMapping(ctx); err != nil {
		_ = cryptsetup(context.Background(), nil, "luksClose", mapperName)
		return err
	}
	return nil
}

// prepareDisk leaves the disk formatted, with a filesystem and the ready
// mark, and returns its checked header. See planDisk for what is decided.
func prepareDisk(ctx context.Context, key []byte, isNew bool) (*checkedHeader, error) {
	hdr, ready, herr := loadHeader()
	step, err := planDisk(herr, ready, isNew)
	if err != nil {
		return nil, err
	}
	if step == stepOpen {
		return hdr, nil
	}
	if step == stepFormat {
		if errors.Is(herr, errNoHeader) {
			say("formatting a new LUKS2 data disk")
		} else {
			// Stopped inside luksFormat: nobody can open it and it never
			// held data.
			say("formatting again a new disk whose first format was stopped (%v)", herr)
		}
		// The key is 32 random bytes, so stretching it adds no safety. Without
		// a fixed count cryptsetup aims at 2 s, paid again at every unlock.
		if err := cryptsetup(ctx, key, "luksFormat", "--type", "luks2", "--cipher", vaultCipher, "--key-size", "512", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--batch-mode", "--key-file=-", diskDevice); err != nil {
			return nil, err
		}
		if hdr, _, err = loadHeader(); err != nil {
			return nil, fmt.Errorf("disk: the new header is refused: %w", err)
		}
	}
	if err := hdr.open(ctx, key); err != nil {
		return nil, err
	}
	mapped := "/dev/mapper/" + mapperName
	makeFS, err := afterCheck(mapperHasFS(mapped), isNew)
	if err != nil {
		_ = cryptsetup(context.Background(), nil, "luksClose", mapperName)
		return nil, err
	}
	if !makeFS {
		// A disk formatted before the ready mark existed: keep it.
		if err := cryptsetup(context.Background(), nil, "luksClose", mapperName); err != nil {
			return nil, err
		}
		return hdr, markReady(ctx)
	}
	if step == stepCheck {
		// The key was written but mkfs never finished: the disk opens, has
		// no filesystem, and never held data.
		say("making the filesystem a stopped first unlock did not finish")
	}
	cmd := exec.CommandContext(ctx, mke2fsBin, "-F", "-q", "-t", "ext4", "-L", "cvdata", mapped)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = cryptsetup(context.Background(), nil, "luksClose", mapperName)
		return nil, fmt.Errorf("mkfs: %w: %s", err, clip(out.Bytes()))
	}
	syscall.Sync()
	if err := cryptsetup(context.Background(), nil, "luksClose", mapperName); err != nil {
		return nil, err
	}
	return hdr, markReady(ctx)
}

// markReady labels the LUKS2 header once the first format has finished,
// so a later unlock never mistakes this disk for an unfinished one.
func markReady(ctx context.Context) error {
	syscall.Sync()
	return cryptsetup(ctx, nil, "config", "--label", readyLabel, diskDevice)
}

func mapperHasFS(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return hasExt4(f)
}

func cryptsetup(ctx context.Context, key []byte, args ...string) error {
	cmd := exec.CommandContext(ctx, cryptsetupBin, args...)
	if key != nil {
		cmd.Stdin = bytes.NewReader(key)
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("cryptsetup %s: %w: %s", args[0], err, clip(out.Bytes()))
	}
	return nil
}

func clip(b []byte) string {
	s := string(bytes.ReplaceAll(bytes.ReplaceAll(b, []byte{'\r'}, []byte{' '}), []byte{'\n'}, []byte{' '}))
	if len(s) > 400 {
		s = s[:400]
	}
	return s
}
