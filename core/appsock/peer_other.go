//go:build !darwin && !linux && !windows

package appsock

import (
	"errors"
	"net"
)

func peerUID(c *net.UnixConn) (uint32, error) {
	return 0, errors.New("peer credentials are not supported on this OS")
}

func peerPID(*net.UnixConn) int { return 0 }
