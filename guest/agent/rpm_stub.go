//go:build !linux

package agent

import (
	"fmt"
	"os"
)

func unpackRPMFile(src, root string) error {
	return fmt.Errorf("rpm unpack is linux-only")
}

func fromRPM(src, root, member, dst string, l *toolLauncher) error {
	return fmt.Errorf("rpm unpack is linux-only")
}

func writeRuntimeCA(root string) error {
	_ = os.MkdirAll(root, 0o755)
	return nil
}
