package wasmhost

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestObserverSymbolsStayBehindFakesTag(t *testing.T) {
	root := wasmhostRepoRoot(t)
	release := buildWasmhostMain(t, root, false)
	releaseNM := goToolNM(t, release)
	if !strings.Contains(releaseNM, "wasmhost.(*Plugin).answer") {
		t.Fatal("release build is missing wasmhost.(*Plugin).answer; the nm check would be vacuous")
	}
	for _, sym := range []string{"hostReplyHook", "hostReplyMu", "ObserveHostReplies", "noteHostReply", "UseCompilationCacheDir"} {
		if strings.Contains(releaseNM, sym) {
			t.Errorf("release build contains observer symbol %s", sym)
		}
	}

	fakes := buildWasmhostMain(t, root, true)
	fakesNM := goToolNM(t, fakes)
	for _, sym := range []string{"hostReplyHook", "hostReplyMu", "ObserveHostReplies", "UseCompilationCacheDir"} {
		if !strings.Contains(fakesNM, sym) {
			t.Errorf("fakes build missing observer symbol %s", sym)
		}
	}
}

func wasmhostRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		b, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil && strings.Contains(string(b), "module github.com/dlebee/credential-vault") {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

func buildWasmhostMain(t *testing.T, root string, fakes bool) string {
	t.Helper()
	dir := t.TempDir()
	mod := "module wasmhostnmcheck\n\ngo 1.26.0\n\nrequire github.com/dlebee/credential-vault v0.0.0\n\nreplace github.com/dlebee/credential-vault => " + root + "\n"
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod), 0o600); err != nil {
		t.Fatal(err)
	}
	sum, err := os.ReadFile(filepath.Join(root, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), sum, 0o600); err != nil {
		t.Fatal(err)
	}
	src := `package main

import (
	"context"
	"os"

	"github.com/dlebee/credential-vault/core/wasmhost"
)

func main() {
	if len(os.Args) > 5 {
		p, _ := wasmhost.Load(context.Background(), nil, wasmhost.Limits{})
		if p != nil {
			_, _ = p.Call(context.Background(), "x", nil)
		}
	}
}
`
	if fakes {
		src = `package main

import (
	"context"
	"os"

	"github.com/dlebee/credential-vault/core/wasmhost"
)

func main() {
	if len(os.Args) > 5 {
		p, _ := wasmhost.Load(context.Background(), nil, wasmhost.Limits{})
		if p != nil {
			_, _ = p.Call(context.Background(), "x", nil)
		}
	}
	wasmhost.ObserveHostReplies(nil)
	_ = wasmhost.UseCompilationCacheDir(os.TempDir())
}
`
	}
	if err := os.WriteFile(filepath.Join(dir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir = dir
	tidy.Env = append(os.Environ(), "GOWORK=off")
	if out, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy fakes=%v: %v\n%s", fakes, err, out)
	}
	bin := filepath.Join(dir, "check")
	args := []string{"build", "-o", bin, "."}
	if fakes {
		args = []string{"build", "-tags", "fakes", "-o", bin, "."}
	}
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build fakes=%v: %v\n%s", fakes, err, out)
	}
	return bin
}

func goToolNM(t *testing.T, bin string) string {
	t.Helper()
	cmd := exec.Command("go", "tool", "nm", bin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go tool nm: %v\n%s", err, out)
	}
	return string(out)
}
