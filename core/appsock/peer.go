package appsock

import (
	"net"
	"sync"
)

// lookupPeerUID is the peer credential check. Production uses the OS
// lookup (getpeereid on darwin). Tests replace it to fake another uid.
var (
	peerUIDMu     sync.RWMutex
	lookupPeerUID = peerUID
)

func peerUIDLookup(c *net.UnixConn) (uint32, error) {
	peerUIDMu.RLock()
	fn := lookupPeerUID
	peerUIDMu.RUnlock()
	return fn(c)
}

func setPeerUIDLookup(fn func(*net.UnixConn) (uint32, error)) {
	peerUIDMu.Lock()
	if fn == nil {
		lookupPeerUID = peerUID
	} else {
		lookupPeerUID = fn
	}
	peerUIDMu.Unlock()
}
