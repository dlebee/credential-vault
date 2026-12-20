package agent

import (
	"errors"
	"net"
)

// DefaultVsockPort is the guest port the app dials.
// Control connections, channel pipes, and the app's own requests share it.
// The first line of each connection says which one it is.
const DefaultVsockPort uint32 = 1031

// ListenVsock listens on a virtio-vsock port. It is implemented on Linux.
// port 0 is rejected on every system.
func ListenVsock(port uint32) (net.Listener, error) {
	if port == 0 {
		return nil, errors.New("agent: vsock port is required")
	}
	return listenVsock(port)
}
