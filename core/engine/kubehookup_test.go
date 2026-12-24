package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/device"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// On makes ~/.kube/config a link to the shared kubeconfig and sets the
// person's file aside; off puts it back byte for byte with its mode. The
// test uses its own home folder, never the real one.
func TestKubeHookupOnOff(t *testing.T) {
	home := t.TempDir()
	e := &Engine{root: filepath.Join(t.TempDir(), "cv root")}
	k := e.kubeHookupFor(home)
	if err := os.MkdirAll(filepath.Dir(k.path), 0o755); err != nil {
		t.Fatal(err)
	}
	orig := "apiVersion: v1\nkind: Config\ncurrent-context: mine\n# no trailing newline"
	if err := os.WriteFile(k.path, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if k.state() != "off" {
		t.Fatalf("state before %s", k.state())
	}
	for i := 0; i < 2; i++ { // twice: still one link, original kept
		if err := k.on(); err != nil {
			t.Fatal(err)
		}
	}
	if !k.linked() {
		t.Fatal("not linked")
	}
	if raw, _ := os.ReadFile(k.aside()); string(raw) != orig {
		t.Fatalf("aside %q", raw)
	}
	if raw, _ := os.ReadFile(k.backup); string(raw) != orig {
		t.Fatalf("backup %q", raw)
	}
	// kubectl reads the shared file through the link.
	shared := "apiVersion: v1\nkind: Config\ncurrent-context: dev/lab\n"
	if err := os.WriteFile(k.target, []byte(shared), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := k.refresh(); err != nil {
		t.Fatal(err)
	}
	if raw, _ := os.ReadFile(k.path); string(raw) != shared {
		t.Fatalf("through link %q", raw)
	}
	if err := k.off(); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(k.path)
	fi, _ := os.Lstat(k.path)
	if string(raw) != orig || fi.Mode()&os.ModeSymlink != 0 || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600) {
		t.Fatalf("after off %q %v", raw, fi.Mode())
	}
	if _, err := os.Lstat(k.aside()); err == nil {
		t.Fatal("aside left behind")
	}

	if runtime.GOOS != "windows" { // a normal Windows user has no symlinks
		// The person's own link (a kubeconfig kept elsewhere) is set aside and
		// put back as the same link.
		mine := filepath.Join(home, "configs", "kube.yaml")
		_ = os.MkdirAll(filepath.Dir(mine), 0o755)
		_ = os.WriteFile(mine, []byte(orig), 0o600)
		_ = os.Remove(k.path)
		_ = os.Symlink(mine, k.path)
		if err := k.on(); err != nil {
			t.Fatal(err)
		}
		if err := k.off(); err != nil {
			t.Fatal(err)
		}
		if dest, _ := os.Readlink(k.path); dest != mine {
			t.Fatalf("own link now %q", dest)
		}
	}

	// No file at all: on links, off removes the link and nothing else.
	_ = os.Remove(k.path)
	if err := k.on(); err != nil {
		t.Fatal(err)
	}
	if err := k.off(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(k.path); err == nil {
		t.Fatal("off left a file where there was none")
	}

	// Something else took ~/.kube/config while on: off leaves it alone and
	// on refuses until the person sorts the set-aside file out.
	_ = os.WriteFile(k.path, []byte(orig), 0o600)
	_ = k.on()
	_ = os.Remove(k.path)
	_ = os.WriteFile(k.path, []byte("written by another tool"), 0o600)
	if k.state() != "conflict" {
		t.Fatalf("state %s", k.state())
	}
	_ = k.off()
	if raw, _ := os.ReadFile(k.path); string(raw) != "written by another tool" {
		t.Fatalf("off replaced someone else's file: %q", raw)
	}
	if err := k.on(); err == nil || !strings.Contains(err.Error(), kubeAsideSuffix) {
		t.Fatalf("on in conflict: %v", err)
	}
}

// The official Kubernetes plugin gets its hookup through macHookup.
func TestKubeMacHookupRequest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	appr := &stubApprover{result: biometric.Approved}
	e := &Engine{root: t.TempDir(), approver: appr}
	m := &manifest.Manifest{ID: "kubernetes", Repository: manifest.OfficialRepository}
	call := func(op string) string {
		r, err := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": op})
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := e.hostMacHookup(context.Background(), "dev", "kubernetes", m, r)
		return string(raw)
	}
	if got := call("get"); !strings.Contains(got, `"state":"off"`) || !strings.Contains(got, `"file":"~/.kube/config"`) {
		t.Fatalf("get %s", got)
	}
	if got := call("on"); !strings.Contains(got, `"state":"on"`) {
		t.Fatalf("on %s", got)
	}
	if len(appr.reqs) != 1 || !strings.Contains(appr.reqs[0].Reason, "kubectl on "+device.This) {
		t.Fatalf("on asked %+v", appr.reqs)
	}
	if got := call("off"); !strings.Contains(got, `"state":"off"`) {
		t.Fatalf("off %s", got)
	}
	other := &manifest.Manifest{ID: "kubernetes", Repository: "github.com/example/cv-kube"}
	r, _ := protocol.NewRequest(protocol.NumberID(1), "macHookup", map[string]string{"op": "on"})
	if raw, _ := e.hostMacHookup(context.Background(), "dev", "kubernetes", other, r); !strings.Contains(string(raw), "has no Mac hookup") {
		t.Fatalf("unofficial %s", raw)
	}
	if _, err := os.Lstat(filepath.Join(home, ".kube", "config")); err == nil {
		t.Fatal("left a kubeconfig behind")
	}
}
