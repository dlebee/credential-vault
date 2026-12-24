//go:build vmtest && windows

package whp_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/ports/vm"
)

// A second VM in one process is refused clearly and leaves the first alone.
func TestSecondInOneProcess(t *testing.T) {
	if *apart {
		t.Skip("every VM has its own process")
	}
	a, _, _ := bootVault(t, "one")
	dir := t.TempDir()
	b, err := whp.New(whp.Config{Images: imagesDir(t), LogDir: dir}).Create(context.Background(),
		vm.Spec{Vault: "two", MemoryMB: 512, CPUs: 1, DiskPath: dir + "/disk.img", DiskKey: make([]byte, 32)})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.Start(context.Background()); err == nil || !strings.Contains(err.Error(), "already runs") {
		t.Fatalf("second start: %v", err)
	}
	if err := agentPing(a); err != nil {
		t.Fatal(err)
	}
}
