//go:build darwin

package platform

import (
	"os"
	"path/filepath"

	"github.com/dlebee/credential-vault/src/core/runner"
	"github.com/dlebee/credential-vault/src/macos/vm"
)

// Images finds the vault images: $CV_IMAGES, else Resources/vm inside the
// app bundle (next to the engine binary).
func Images() vm.Images {
	dir := os.Getenv("CV_IMAGES")
	if dir == "" {
		exe, _ := os.Executable()
		exe, _ = filepath.EvalSymlinks(exe)
		dir = filepath.Join(filepath.Dir(exe), "..", "Resources", "vm")
	}
	return vm.Images{Kernel: filepath.Join(dir, "Image"), Initrd: filepath.Join(dir, "initramfs.gz"), Base: filepath.Join(dir, "base.ext4")}
}

// StartVault boots a vault VM.
func StartVault(spec runner.Spec, diskKey []byte) (runner.Vault, error) {
	cfg := vm.Config{Images: Images(), DataDisk: spec.DataDisk, Allow: spec.Allow, OnCommand: spec.OnCommand,
		MemoryMB: uint64(spec.MemoryMB), CPUs: uint(spec.CPUs)}
	if spec.OnEgress != nil {
		cfg.OnEgress = func(e vm.Egress) {
			spec.OnEgress(runner.Egress{Target: e.Target, Allowed: e.Allowed, Sent: e.Sent, Received: e.Received, Duration: e.Duration, Err: e.Err})
		}
	}
	return vm.Start(cfg, diskKey)
}
