package kevaso_test

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestSourceManifestParses(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot(t), "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "kevaso" || m.Path != "plugins/kevaso" {
		t.Fatalf("manifest %+v", m)
	}
	daemon, ok := m.Daemons["kvod"]
	if !ok {
		t.Fatal("missing daemon kvod")
	}
	if ch := daemon.Channels["kvo"]; ch.Type != manifest.ChannelUnix || !ch.HTTP {
		t.Fatalf("kvo channel %+v", ch)
	}
}

// Kevaso has pre-releases only. The range takes the later ones too, and not one
// from before proxied contexts, or of a next version nobody has tried.
func TestToolRange(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(moduleRoot(t), "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	versions, err := toolsrc.ParseRange(m.Tools["kvo"].Version)
	if err != nil {
		t.Fatal(err)
	}
	for v, want := range map[string]bool{"0.1.0-rc.30": false, "0.1.0-rc.31": true, "0.1.0-rc.32": true, "0.1.0-rc.100": true, "0.1.0": true, "0.1.7": true, "0.1.8-rc.1": false, "0.2.0-rc.1": false, "0.2.0": false} {
		if got, err := versions.Match("v" + v); err != nil || got != want {
			t.Errorf("%s: %v, %v", v, got, err)
		}
	}
}

func TestDistRelease(t *testing.T) {
	requireWasip1(t)
	root := moduleRoot(t)
	dist := t.TempDir()

	runMakeDist(t, root, dist)
	checkDist(t, dist)

	first := snapshotDist(t, dist)
	runMakeDist(t, root, dist)
	second := snapshotDist(t, dist)
	if len(first) != len(second) {
		t.Fatalf("rebuild file count %d vs %d", len(first), len(second))
	}
	for name, sum := range first {
		if second[name] != sum {
			t.Fatalf("%s changed across rebuilds", name)
		}
	}
}

func runMakeDist(t *testing.T, root, dist string) {
	t.Helper()
	cmd := exec.Command("make", "dist", "DIST="+dist)
	cmd.Dir = root
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("make dist: %v\n%s", err, out)
	}
}

func checkDist(t *testing.T, dist string) {
	t.Helper()
	wantFiles := []string{
		"cvplugin.yaml",
		"plugin.wasm",
		"kvod-linux-arm64",
		"kvod-linux-amd64",
		"SHA256SUMS",
	}
	entries, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, e := range entries {
		got[e.Name()] = true
	}
	for _, name := range wantFiles {
		if !got[name] {
			t.Errorf("missing %s", name)
		}
	}
	if len(got) != len(wantFiles) {
		t.Errorf("dist files %v", got)
	}

	sums := readSHA256SUMS(t, filepath.Join(dist, "SHA256SUMS"))
	for _, name := range wantFiles {
		if name == "SHA256SUMS" {
			continue
		}
		path := filepath.Join(dist, name)
		sum := fileSHA256(t, path)
		if sums[name] != sum {
			t.Errorf("%s digest %s, SHA256SUMS %s", name, sum, sums[name])
		}
		if _, ok := sums[name]; !ok {
			t.Errorf("SHA256SUMS missing %s", name)
		}
	}
	if len(sums) != 4 {
		t.Errorf("SHA256SUMS entries %d, want 4", len(sums))
	}

	raw, err := os.ReadFile(filepath.Join(dist, "cvplugin.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse(raw)
	if err != nil {
		t.Fatalf("manifest: %v", err)
	}
	if m.ID != "kevaso" || m.Version != "0.1.0" || m.Protocol != "cv.plugin.v1" {
		t.Fatalf("manifest identity %+v", m)
	}
	if m.Author != "credential-vault" || m.Repository != "github.com/dlebee/credential-vault" || m.Path != "plugins/kevaso" {
		t.Fatalf("manifest origin %+v", m)
	}
	if tool, ok := m.Tools["kvo"]; !ok || len(m.Tools) != 1 || tool.From != "github:dlebee/kevaso" {
		t.Fatalf("tools %+v", m.Tools)
	}
	if m.NetworkRules == nil || !m.NetworkRules.Dynamic || len(m.NetworkRules.Static) != 0 {
		t.Fatalf("networkRules %+v", m.NetworkRules)
	}
	daemon, ok := m.Daemons["kvod"]
	if !ok {
		t.Fatal("missing daemon kvod")
	}
	if ch := daemon.Channels["kvo"]; ch.Type != manifest.ChannelUnix || !ch.HTTP {
		t.Fatalf("kvo channel %+v", ch)
	}
	for _, name := range []string{"plugin.wasm", "kvod-linux-arm64", "kvod-linux-amd64"} {
		want := "sha256:" + fileSHA256(t, filepath.Join(dist, name))
		if m.Assets[name] != want {
			t.Errorf("asset %s digest %s, want %s", name, m.Assets[name], want)
		}
	}

	home, _ := os.UserHomeDir()
	for _, name := range wantFiles {
		body, err := os.ReadFile(filepath.Join(dist, name))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(body), "/Users/") {
			t.Errorf("%s contains /Users/", name)
		}
		if home != "" && strings.Contains(string(body), home) {
			t.Errorf("%s contains the home directory path", name)
		}
	}
}

func readSHA256SUMS(t *testing.T, path string) map[string]string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		sum, name, ok := strings.Cut(line, "  ")
		if !ok {
			fields := strings.Fields(line)
			if len(fields) != 2 {
				t.Fatalf("SHA256SUMS line %q", line)
			}
			sum, name = fields[0], fields[1]
		}
		out[name] = sum
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func snapshotDist(t *testing.T, dist string) map[string]string {
	t.Helper()
	out := map[string]string{}
	entries, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		out[e.Name()] = fileSHA256(t, filepath.Join(dist, e.Name()))
	}
	return out
}

func requireWasip1(t *testing.T) {
	t.Helper()
	out, err := exec.Command("go", "tool", "dist", "list").Output()
	if err != nil {
		t.Skipf("GOOS=wasip1 GOARCH=wasm builds are unavailable: go tool dist list: %v", err)
	}
	if !strings.Contains(string(out), "wasip1/wasm") {
		t.Skip("GOOS=wasip1 GOARCH=wasm builds are unavailable: this toolchain does not list wasip1/wasm")
	}
}

func moduleRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(1)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	return filepath.Dir(file)
}
