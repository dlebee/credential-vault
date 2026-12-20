//go:build !unix

package supervisor

import "os/exec"

// prepareCmd is a no-op where process groups are not available.
func prepareCmd(cmd *exec.Cmd) {}

// enterRoot is a no-op off Linux: only the vault guest uses a tool root.
func enterRoot(cmd *exec.Cmd, root string) {}
