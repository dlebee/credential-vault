//go:build darwin && integration

// Boots a real vault VM. Needs build/images (scripts/build-images.sh) and a
// test binary signed with the virtualization entitlement: make vmtest.
package vm

import (
	"bytes"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func images(t *testing.T) Images {
	root, _ := filepath.Abs("../../../build/images")
	im := Images{Kernel: root + "/Image", Initrd: root + "/initramfs.gz", Base: root + "/base.ext4"}
	if _, err := os.Stat(im.Base); err != nil {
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
	var mu sync.Mutex
	var egress []Egress
	cfg := Config{Images: im, DataDisk: filepath.Join(dir, "data.img"),
		Allow:    []string{"login.microsoftonline.com:443"},
		OnEgress: func(e Egress) { mu.Lock(); egress = append(egress, e); mu.Unlock() }}
	if os.Getenv("CV_CONSOLE") != "" {
		cfg.Console = os.Stderr
	}

	t0 := time.Now()
	v, err := Start(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("first boot (formats the data disk): %v", time.Since(t0).Round(time.Millisecond))

	// The minimal base: git, no plugin tools (they're installed per vault).
	if code, out := run(t, v, "sh", "-c", "git --version && ! command -v az && ! command -v kubectl && echo minimal"); code != 0 || !strings.Contains(out, "minimal") {
		t.Fatalf("base image: %d %s", code, out)
	}
	if _, out := run(t, v, "ls", "/sys/class/net"); strings.TrimSpace(out) != "lo" {
		t.Fatalf("network devices: %q", out)
	}
	if code, out := run(t, v, "curl", "-sS", "-o", "/dev/null", "-w", "%{http_code}", "https://login.microsoftonline.com/common/v2.0/.well-known/openid-configuration"); code != 0 || out != "200" {
		t.Fatalf("allowed site: %d %s", code, out)
	}
	if code, _ := run(t, v, "curl", "-sS", "-o", "/dev/null", "https://example.com/"); code == 0 {
		t.Fatal("example.com was reachable")
	}
	run(t, v, "sh", "-c", "echo vault-secret-marker-42 > /root/marker && sync")
	v.Stop()
	time.Sleep(500 * time.Millisecond)

	mu.Lock()
	var sawAllow, sawDeny bool
	for _, e := range egress {
		if e.Target == "login.microsoftonline.com:443" && e.Allowed && e.Received > 0 {
			sawAllow = true
		}
		if e.Target == "example.com:443" && !e.Allowed {
			sawDeny = true
		}
	}
	mu.Unlock()
	if !sawAllow || !sawDeny {
		t.Fatalf("egress log incomplete: %+v", egress)
	}

	raw, _ := os.ReadFile(cfg.DataDisk)
	if strings.Contains(string(raw), "vault-secret-marker-42") {
		t.Fatal("plaintext found in the data disk file")
	}

	t0 = time.Now()
	v2, err := Start(cfg, key)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("second boot: %v", time.Since(t0).Round(time.Millisecond))
	if _, out := run(t, v2, "cat", "/root/marker"); strings.TrimSpace(out) != "vault-secret-marker-42" {
		t.Fatalf("data did not survive a restart: %q", out)
	}
	v2.Stop()
	time.Sleep(500 * time.Millisecond)

	wrong := make([]byte, 32)
	rand.Read(wrong)
	if v3, err := Start(cfg, wrong); err == nil {
		_, out := run(t, v3, "cat", "/root/marker")
		v3.Stop()
		t.Fatalf("wrong key opened the vault: %q", out)
	}
	time.Sleep(500 * time.Millisecond)
	v4, err := Start(cfg, key)
	if err != nil {
		t.Fatalf("right key after a wrong-key attempt: %v", err)
	}
	if _, out := run(t, v4, "cat", "/root/marker"); strings.TrimSpace(out) != "vault-secret-marker-42" {
		t.Fatalf("data lost after a wrong-key attempt: %q", out)
	}
	v4.Stop()
}

// A rule removed while a tunnel to its host is open closes the tunnel
// (lab e14, Q5): a slow download from a local server stops at once.
func TestSetAllowCutsOpenTunnel(t *testing.T) {
	im := images(t)
	slow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for i := 0; i < 200; i++ {
			if _, err := w.Write(bytes.Repeat([]byte("x"), 1024)); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			time.Sleep(50 * time.Millisecond)
		}
	}))
	defer slow.Close()
	target := strings.TrimPrefix(slow.URL, "https://")
	key := make([]byte, 32)
	rand.Read(key)
	var mu sync.Mutex
	var egress []Egress
	v, err := Start(Config{Images: im, DataDisk: filepath.Join(t.TempDir(), "data.img"), Allow: []string{target},
		OnEgress: func(e Egress) { mu.Lock(); egress = append(egress, e); mu.Unlock() }}, key)
	if err != nil {
		t.Fatal(err)
	}
	defer v.Stop()
	done := make(chan string, 1)
	t0 := time.Now()
	go func() {
		_, out := run(t, v, "sh", "-c", "curl -sk -o /dev/null -w '%{size_download}' "+slow.URL+" ; echo \" exit=$?\"")
		done <- out
	}()
	time.Sleep(2 * time.Second) // the download is running (it needs 10 s)
	v.SetAllow(nil)
	var out string
	select {
	case out = <-done:
	case <-time.After(8 * time.Second):
		t.Fatal("the open tunnel survived its rule's removal")
	}
	t.Logf("download cut after %v: %s", time.Since(t0).Round(time.Millisecond), out)
	if strings.HasPrefix(out, "204800") {
		t.Fatalf("the whole file came through: %s", out)
	}
	if code, _ := run(t, v, "curl", "-sk", "-o", "/dev/null", "--max-time", "5", slow.URL); code == 0 {
		t.Fatal("a new connection got through after the rule was removed")
	}
	mu.Lock()
	defer mu.Unlock()
	cut := false
	for _, e := range egress {
		if e.Target == target && strings.Contains(e.Err, "rule was removed") {
			cut = true
		}
	}
	if !cut {
		t.Fatalf("egress log: %+v", egress)
	}
}
