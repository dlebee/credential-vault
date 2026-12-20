//go:build !unix

package supervisor

import (
	"fmt"
	"os"
	"syscall"
)

// signalPID signals pid. Process groups are not used on this OS.
func signalPID(pid int, sig syscall.Signal) error {
	if pid <= 0 {
		return fmt.Errorf("supervisor: signal: invalid pid %d", pid)
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return err
	}
	return p.Signal(sig)
}
