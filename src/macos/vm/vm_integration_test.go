//go:build darwin && integration

// Boots a real vault VM. Needs build/images (scripts/build-images.sh) and a
// test binary signed with the virtualization entitlement: make vmtest.
// Network rules and runtimes are tested through the engine (src/cmd/cv,
// make e2etest), which installs what the vault needs.
package vm

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func images(t *testing.T) Images {
	root, _ := filepath.Abs("../../../build/images")
	im := Images{Kernel: root + "/Image", Initrd: root + "/initramfs.gz"}
	if _, err := os.Stat(im.Initrd); err != nil {
		t.Skip("no vault images; run scripts/build-images.sh")
	}
	return im
}

func run(t *testing.T, v *VM, argv ...string) (int, string) {
	t.Helper()
	var lines []string
	code, err := v.Run(argv, 60*time.Second, func(l string) { lines = append(lines, l) })
	if err != nil {
		t.Fatalf("%v: %v", argv, err)
	}
	return code, strings.Join(lines, "\n")
}

func TestVaultVM(t *testing.T) {
	im := images(t)
	dir := t.TempDir()
	key := make([]byte, 32)
	rand.Read(key)
	cfg := Config{Images: im, DataDisk: filepath.Join(dir, "data.img"), Allow: []string{"login.microsoftonline.com:443"}}
	if os.Getenv("CV_CONSOLE") != "" {
		cfg.Console = os.Stderr
	}

	t0 := time.Now()
	v, err := Start(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first boot (formats the data disk): %v", time.Since(t0).Round(time.Millisecond))

	// No base image (lab e16): an empty vault has no shell and no tools.
	for _, argv := range [][]string{{"sh", "-c", "true"}, {"bash"}, {"ls", "/"}, {"az", "version"}} {
		if code, out := run(t, v, argv...); code != 127 || !strings.Contains(out, "not found in this vault") {
			t.Fatalf("%v in an empty vault: %d %q", argv, code, out)
		}
	}
	// What the vault keeps is on the encrypted disk: an SSH key made there.
	pub, err := v.Admin("keygen marker-key-42")
	if err != nil || !strings.HasPrefix(pub, "ssh-ed25519 ") {
		t.Fatalf("keygen: %v %q", err, pub)
	}
	v.Stop()
	time.Sleep(500 * time.Millisecond)

	raw, _ := os.ReadFile(cfg.DataDisk)
	if strings.Contains(string(raw), "marker-key-42") || strings.Contains(string(raw), "openssh-key-v1") {
		t.Fatal("plaintext found in the data disk file")
	}

	pubkeys := func(v *VM) string {
		out, err := v.Admin("pubkeys")
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	t0 = time.Now()
	v2, err := Start(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second boot: %v", time.Since(t0).Round(time.Millisecond))
	if !strings.Contains(pubkeys(v2), strings.Fields(pub)[1]) {
		t.Fatal("data did not survive a restart")
	}
	v2.Stop()
	time.Sleep(500 * time.Millisecond)

	wrong := make([]byte, 32)
	rand.Read(wrong)
	if v3, err := Start(cfg, wrong); err == nil {
		out := pubkeys(v3)
		v3.Stop()
		t.Fatalf("wrong key opened the vault: %q", out)
	}
	time.Sleep(500 * time.Millisecond)
	v4, err := Start(cfg, key)
	if err != nil {
		t.Fatalf("right key after a wrong-key attempt: %v", err)
	}
	if !strings.Contains(pubkeys(v4), strings.Fields(pub)[1]) {
		t.Fatal("data lost after a wrong-key attempt")
	}
	v4.Stop()
}
