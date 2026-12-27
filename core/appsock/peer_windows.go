//go:build windows

package appsock

import (
	"errors"
	"fmt"
	"net"
	"os"
	"unsafe"

	"github.com/dlebee/credential-vault/core/winsec"
	"golang.org/x/sys/windows"
)

// sioAFUnixGetPeerPID is SIO_AF_UNIX_GETPEERPID from afunix.h.
const sioAFUnixGetPeerPID = 0x58000100

// peerUID returns os.Geteuid() when the process on the other end of c runs
// as this Windows user, or the person this service works for, and an error
// otherwise. Windows has no numeric uid; the comparison is on SIDs.
func peerUID(c *net.UnixConn) (uint32, error) {
	pid, err := peerProcess(c)
	if err != nil {
		return 0, err
	}
	peer, err := winsec.ProcessUser(pid)
	if winsec.Guest() != nil && errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// A service may not look at a person's programs. The socket's access
		// list has already kept everybody else out: Windows refuses a connect
		// without write access to the socket's file (TestSocketRights).
		return uint32(os.Geteuid()), nil
	}
	if err != nil {
		return 0, err
	}
	ok, err := winsec.Peer(peer)
	if err != nil {
		return 0, err
	}
	if !ok {
		return 0, fmt.Errorf("peer process %d runs as another user", pid)
	}
	return uint32(os.Geteuid()), nil
}

// peerProcess returns the process on the other end of c.
func peerProcess(c *net.UnixConn) (uint32, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return 0, err
	}
	var pid, n uint32
	var sockErr error
	if err := raw.Control(func(fd uintptr) {
		sockErr = windows.WSAIoctl(windows.Handle(fd), sioAFUnixGetPeerPID, nil, 0,
			(*byte)(unsafe.Pointer(&pid)), uint32(unsafe.Sizeof(pid)), &n, nil, 0)
	}); err != nil {
		return 0, err
	}
	if sockErr != nil {
		return 0, fmt.Errorf("peer process: %w", sockErr)
	}
	return pid, nil
}

// peerPID returns the process on the other end of c, or 0.
func peerPID(c *net.UnixConn) int {
	pid, err := peerProcess(c)
	if err != nil {
		return 0
	}
	return int(pid)
}
