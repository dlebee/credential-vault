package loginbox

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	port "github.com/dlebee/credential-vault/core/ports/loginbox"
)

func TestCmdline(t *testing.T) {
	got := cmdline(port.Request{URL: "https://github.com/login/device", Code: "ABCD-1234"}, 2)
	want := "console=hvc0 quiet ipv6.disable=1 cvmode=device cvurl=https://github.com/login/device cvcode=ABCD-1234"
	if got != want {
		t.Fatalf("cmdline = %q", got)
	}
	if got := cmdline(port.Request{URL: "https://example.com/"}, 1); got != "console=hvc0 quiet ipv6.disable=1 cvmode=device cvurl=https://example.com/ cvscale=1" {
		t.Fatalf("cmdline = %q", got)
	}
}

func TestAvailable(t *testing.T) {
	dir := t.TempDir()
	if available(dir, nil) || available("", nil) {
		t.Fatal("an empty directory is available")
	}
	for _, f := range []string{kernelFile, initrdFile} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if available(dir, nil) {
		t.Fatal("available without the disk")
	}
	if err := os.WriteFile(filepath.Join(dir, diskFile), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if available(dir, nil) {
		t.Fatal("available with an empty disk")
	}
	if err := os.WriteFile(filepath.Join(dir, diskFile), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !available(dir, nil) {
		t.Fatal("not available with all files")
	}
	// An image of another version is there, but not ready.
	if available(dir, func() bool { return false }) || !available(dir, func() bool { return true }) {
		t.Fatal("the version check is not used")
	}
}

func TestTokenCmdline(t *testing.T) {
	key := strings.Repeat("A", 43) + "="
	got := tokenCmdline(port.TokenRequest{URL: "https://cloud.linode.com/profile/tokens", Label: "Linode CLI", Key: key}, 2)
	want := "console=hvc0 quiet ipv6.disable=1 cvmode=token cvurl=https://cloud.linode.com/profile/tokens cvkey=" + key + " cvlabel=Linode_CLI"
	if got != want {
		t.Fatalf("tokenCmdline = %q", got)
	}
}
