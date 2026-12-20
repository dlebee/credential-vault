//go:build linux

package agent

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

func (l LUKS) open(ctx context.Context, key []byte) error {
	bin := cryptsetupBin(l.Cryptsetup)
	cmd := exec.CommandContext(ctx, bin, "luksOpen", "--batch-mode", "--key-file=-", l.Device, l.Name)
	cmd.Stdin = bytes.NewReader(key)
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("luks open %s: %w: %s", l.Device, err, clipOutput(out.Bytes()))
	}
	if err := os.MkdirAll(l.MountPoint, 0o700); err != nil {
		l.closeMapping(bin)
		return fmt.Errorf("luks: mount point: %w", err)
	}
	mount := exec.CommandContext(ctx, "mount", "-o", "nosuid,nodev", "/dev/mapper/"+l.Name, l.MountPoint)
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
