package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeDiskTools writes a cryptsetup and a mount that only record how they
// were called.
func fakeDiskTools(t *testing.T) (cryptsetup, mount, log string) {
	t.Helper()
	dir := t.TempDir()
	log = filepath.Join(dir, "log")
	for _, name := range []string{"cryptsetup", "mount"} {
		script := "#!/bin/sh\necho " + name + " \"$@\" >> " + log + "\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, "cryptsetup"), filepath.Join(dir, "mount"), log
}

func calls(t *testing.T, log string) []string {
	t.Helper()
	raw, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	return strings.Split(strings.TrimSpace(string(raw)), "\n")
}

// The mapping is checked after it is opened and before anything is
// mounted from it. A refused mapping is closed and never mounted.
func TestLUKSCheckRunsBeforeMount(t *testing.T) {
	cryptsetup, mount, log := fakeDiskTools(t)
	mnt := filepath.Join(t.TempDir(), "root")
	var seen []string
	l := LUKS{
		Device: "/dev/vda", Name: "cvdata", MountPoint: mnt,
		Cryptsetup: cryptsetup, Mount: mount, Header: "/run/cvdisk/header",
		Check: func(context.Context) error {
			seen = calls(t, log)
			return nil
		},
	}
	if err := l.openAndMount(context.Background(), []byte("k")); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 || seen[0] != "cryptsetup luksOpen --batch-mode --key-file=- --header /run/cvdisk/header /dev/vda cvdata" {
		t.Fatalf("at the check: %q", seen)
	}
	got := calls(t, log)
	if len(got) != 2 || got[1] != "mount -o nosuid,nodev /dev/mapper/cvdata "+mnt {
		t.Fatalf("calls %q", got)
	}

	if err := os.Remove(log); err != nil {
		t.Fatal(err)
	}
	l.Check = func(context.Context) error { return errors.New("the mapping's cipher is cipher_null-ecb") }
	err := l.openAndMount(context.Background(), []byte("k"))
	if err == nil || !strings.Contains(err.Error(), "cipher_null") {
		t.Fatalf("err %v", err)
	}
	got = calls(t, log)
	if len(got) != 2 || !strings.HasPrefix(got[0], "cryptsetup luksOpen") || got[1] != "cryptsetup luksClose cvdata" {
		t.Fatalf("a refused mapping: calls %q", got)
	}
}

func TestLUKSOpenArgs(t *testing.T) {
	l := LUKS{Device: "/dev/vda", Name: "cvdata", MountPoint: "/root"}
	if got := strings.Join(l.openArgs(), " "); got != "luksOpen --batch-mode --key-file=- /dev/vda cvdata" {
		t.Fatalf("%q", got)
	}
	for _, bad := range []LUKS{
		{Device: "/dev/vda", Name: "cv", MountPoint: "/mnt", Header: "header"},
		{Device: "/dev/vda", Name: "cv", MountPoint: "/mnt", Header: "/run/../etc/header"},
		{Device: "/dev/vda", Name: "cv", MountPoint: "/mnt", Mount: "/bin/mount -o x"},
	} {
		if err := bad.Unlock(context.Background(), []byte("k")); err == nil || strings.Contains(err.Error(), "not supported") {
			t.Fatalf("%+v: %v", bad, err)
		}
	}
}

type newDisk struct {
	memDisk
	isNew []bool
}

func (d *newDisk) UnlockDisk(ctx context.Context, key []byte, isNew bool) error {
	d.isNew = append(d.isNew, isNew)
	return d.Unlock(ctx, key)
}

// The host says when a vault is new; the disk is told only then.
func TestUnlockPassesNewVault(t *testing.T) {
	for line, want := range map[string]bool{
		`{"op":"unlock","key":"AQIDBA=="}`:             false,
		`{"op":"unlock","key":"AQIDBA==","new":false}`: false,
		`{"op":"unlock","key":"AQIDBA==","new":true}`:  true,
	} {
		disk := &newDisk{}
		_, ln := servePlain(t, t.TempDir(), 0, disk)
		if got := exchange(t, dial(t, ln), line+"\n", nil, false); got != "ok\n" {
			t.Fatalf("%s: reply %q", line, got)
		}
		if len(disk.isNew) != 1 || disk.isNew[0] != want {
			t.Fatalf("%s: disk was told %v", line, disk.isNew)
		}
	}
	disk := &newDisk{}
	_, ln := servePlain(t, t.TempDir(), 0, disk)
	got := exchange(t, dial(t, ln), `{"op":"unlock","key":"AQIDBA==","new":"yes"}`+"\n", nil, false)
	if !strings.HasPrefix(got, "error") || len(disk.isNew) != 0 {
		t.Fatalf("reply %q, disk told %v", got, disk.isNew)
	}
}
