//go:build linux

package main

import (
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The request is laid out by hand in dmtable.go, which also builds off
// Linux for its tests. These lines fail to compile if its numbers are not
// the kernel's.
var (
	_ = [1]struct{}{}[dmTableStatus-unix.DM_TABLE_STATUS]
	_ = [1]struct{}{}[dmStatusTable-unix.DM_STATUS_TABLE_FLAG]
	_ = [1]struct{}{}[dmBufferFull-unix.DM_BUFFER_FULL_FLAG]
	_ = [1]struct{}{}[dmIoctlSize-unix.SizeofDmIoctl]
	_ = [1]struct{}{}[dmTargetSpecSize-unix.SizeofDmTargetSpec]
	_ = [1]struct{}{}[dmNameLen-len(unix.DmIoctl{}.Name)]
)

// readDMTable asks the kernel for the table of the mapping called name.
func readDMTable(name string) ([]dmTarget, error) {
	ctl, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("dm: %w", err)
	}
	defer ctl.Close()
	buf, err := dmRequest(name, 16<<10)
	if err != nil {
		return nil, err
	}
	// The table may hold the key itself.
	defer clear(buf)
	if _, _, errno := unix.Syscall(unix.SYS_IOCTL, ctl.Fd(), dmTableStatus, uintptr(unsafe.Pointer(&buf[0]))); errno != 0 {
		return nil, fmt.Errorf("dm: table of %s: %w", name, errno)
	}
	return parseDMTable(buf)
}

// diskIdentity is the disk's device number as a table names it, and its
// size in bytes.
func diskIdentity(path string) (string, uint64, error) {
	var st unix.Stat_t
	if err := unix.Stat(path, &st); err != nil {
		return "", 0, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFBLK {
		return "", 0, fmt.Errorf("%s is not a disk", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	size, err := unix.IoctlGetInt(int(f.Fd()), unix.BLKGETSIZE64)
	if err != nil {
		return "", 0, err
	}
	return fmt.Sprintf("%d:%d", unix.Major(uint64(st.Rdev)), unix.Minor(uint64(st.Rdev))), uint64(size), nil
}
