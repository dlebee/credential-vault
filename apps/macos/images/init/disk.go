//go:build linux

package main

import (
	"bytes"
	"context"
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

// vaultDisk formats a fresh disk as LUKS2 on first unlock, then opens it
// through the agent's LUKS implementation. A later unlock of an already
// mounted disk succeeds so the engine can send the same key again.
type vaultDisk struct {
	mu     sync.Mutex
	opened bool
}

func (d *vaultDisk) Unlock(ctx context.Context, key []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.opened {
		return nil
	}
	if err := prepareDisk(ctx, key); err != nil {
		return err
	}
	luks := agent.LUKS{Device: diskDevice, Name: mapperName, MountPoint: mountPoint}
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

func prepareDisk(ctx context.Context, key []byte) error {
	luks := isLUKS(ctx)
	step := planDisk(luks, headerOnDisk())
	switch step {
	case stepNone:
		return nil
	case stepFormat:
		if luks {
			// Stopped inside luksFormat: a header with no keyslot, which
			// nobody can open and which never held data.
			say("finishing a LUKS2 format that was stopped before its key was written")
		} else {
			say("formatting a new LUKS2 data disk")
		}
		// The key is 32 random bytes, so stretching it adds no safety. Without
		// a fixed count cryptsetup aims at 2 s, paid again at every unlock.
		if err := cryptsetup(ctx, key, "luksFormat", "--type", "luks2", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000", "--batch-mode", "--key-file=-", diskDevice); err != nil {
			return err
		}
	}
	if err := cryptsetup(ctx, key, "luksOpen", "--batch-mode", "--key-file=-", diskDevice, mapperName); err != nil {
		return err
	}
	mapped := "/dev/mapper/" + mapperName
	if step == stepCheck {
		if mapperHasFS(mapped) {
			// A disk formatted before the ready mark existed: keep it.
			if err := cryptsetup(context.Background(), nil, "luksClose", mapperName); err != nil {
				return err
			}
			return markReady(ctx)
		}
		// The key was written but mkfs never finished: the disk opens, has
		// no filesystem, and never held data.
		say("making the filesystem a stopped first unlock did not finish")
	}
	cmd := exec.CommandContext(ctx, "mke2fs", "-F", "-q", "-t", "ext4", "-L", "cvdata", mapped)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		_ = cryptsetup(context.Background(), nil, "luksClose", mapperName)
		return fmt.Errorf("mkfs: %w: %s", err, clip(out.Bytes()))
	}
	syscall.Sync()
	if err := cryptsetup(context.Background(), nil, "luksClose", mapperName); err != nil {
		return err
	}
	return markReady(ctx)
}

// markReady labels the LUKS2 header once the first format has finished,
// so a later unlock never mistakes this disk for an unfinished one.
func markReady(ctx context.Context) error {
	syscall.Sync()
	return cryptsetup(ctx, nil, "config", "--label", readyLabel, diskDevice)
}

func headerOnDisk() luksInfo {
	f, err := os.Open(diskDevice)
	if err != nil {
		return luksInfo{}
	}
	defer f.Close()
	return readLUKS(f)
}

func mapperHasFS(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	return hasExt4(f)
}

func isLUKS(ctx context.Context) bool {
	cmd := exec.CommandContext(ctx, "cryptsetup", "isLuks", diskDevice)
	return cmd.Run() == nil
}

func cryptsetup(ctx context.Context, key []byte, args ...string) error {
	cmd := exec.CommandContext(ctx, "cryptsetup", args...)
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
