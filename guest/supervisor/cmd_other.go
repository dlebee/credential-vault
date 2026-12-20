//go:build !unix

package supervisor

import (
	"os"
	"os/exec"
)

// prepareCmd is a no-op where process groups are not available.
func prepareCmd(cmd *exec.Cmd) {}

// enterRoot is a no-op off Linux: only the vault guest uses a tool root.
func enterRoot(cmd *exec.Cmd, root string) {}

// peakMemory is unknown here.
func peakMemory(st *os.ProcessState) int64 { return 0 }
