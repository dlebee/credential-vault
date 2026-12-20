// Package agent is the process inside the vault.
//
// It accepts connections on a listener the caller provides. In a real vault
// that listener is vsock ([ListenVsock]); tests pass a unix listener. The
// first line is either a spec/wire open or the app's own request to unlock
// the disk, install a tool, or list status. A plugin control connection
// dials each named daemon's control socket and forwards JSON-RPC both ways.
package agent
