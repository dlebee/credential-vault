package agent

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// toolTree is an unpacked tool: a launcher, a root with a binary, a
// library, a symlink and a folder.
func toolTree(t *testing.T) string {
	t.Helper()
	base := t.TempDir()
	write := func(rel, content string, mode os.FileMode) {
		p := filepath.Join(base, rel)
		must(t, os.MkdirAll(filepath.Dir(p), 0o755))
		must(t, os.WriteFile(p, []byte(content), mode))
	}
	write("az", "#!/run/cv/cvexec\nexec $HERE/az.root/usr/bin/az\n", 0o755)
	write("az.root/usr/bin/az", "the az binary", 0o755)
	write("az.root/usr/lib/libaz.so.1", "the library", 0o644)
	write("az.root/usr/lib/az/cli.py", "print('az')\n", 0o644)
	must(t, os.Symlink("libaz.so.1", filepath.Join(base, "az.root/usr/lib/libaz.so")))
	must(t, os.MkdirAll(filepath.Join(base, "az.root/var/empty"), 0o755))
	// Another tool beside it is not part of this one.
	write("kubectl", "kubectl", 0o755)
	return base
}

var azRoots = []string{"az", ".az.bin", "az.root", "az.wheels", "az.site"}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestBuildManifest(t *testing.T) {
	base := toolTree(t)
	m, err := buildManifest(base, azRoots)
	must(t, err)
	again, err := buildManifest(base, azRoots)
	must(t, err)
	if !bytes.Equal(m, again) {
		t.Fatal("the same tree gave two manifests")
	}
	want, err := parseManifest(m)
	must(t, err)
	sum := sha256.Sum256([]byte("the az binary"))
	bin := want["az.root/usr/bin/az"]
	if bin.Kind != "f" || bin.Mode != 0o755 || bin.Size != 13 || bin.Sum != hex.EncodeToString(sum[:]) {
		t.Fatalf("binary entry %+v", bin)
	}
	if l := want["az.root/usr/lib/libaz.so"]; l.Kind != "l" || l.Link != "libaz.so.1" {
		t.Fatalf("symlink entry %+v", l)
	}
	if d := want["az.root/var/empty"]; d.Kind != "d" || d.Mode != 0o755 {
		t.Fatalf("folder entry %+v", d)
	}
	if _, ok := want["kubectl"]; ok || len(want) != 12 {
		t.Fatalf("%d entries, another tool listed: %v", len(want), ok)
	}
}

func TestVerifyTree(t *testing.T) {
	evil := "the ev binary" // the same size as the real one
	cases := []struct {
		name    string
		change  func(t *testing.T, base string)
		changed bool
		removed int
	}{
		{"untouched", func(*testing.T, string) {}, false, 0},
		{"content changed, same size", func(t *testing.T, base string) {
			must(t, os.WriteFile(filepath.Join(base, "az.root/usr/bin/az"), []byte(evil), 0o755))
		}, true, 0},
		{"content changed, another size", func(t *testing.T, base string) {
			must(t, os.WriteFile(filepath.Join(base, "az.root/usr/lib/az/cli.py"), []byte("import evil\n"), 0o644))
		}, true, 0},
		{"launcher changed", func(t *testing.T, base string) {
			must(t, os.WriteFile(filepath.Join(base, "az"), []byte("#!/run/cv/cvexec\nexec /root/evil\n"), 0o755))
		}, true, 0},
		{"mode changed", func(t *testing.T, base string) {
			must(t, os.Chmod(filepath.Join(base, "az.root/usr/lib/libaz.so.1"), 0o755))
		}, true, 0},
		{"made setuid", func(t *testing.T, base string) {
			must(t, os.Chmod(filepath.Join(base, "az.root/usr/bin/az"), 0o755|os.ModeSetuid))
		}, true, 0},
		{"folder mode changed", func(t *testing.T, base string) {
			must(t, os.Chmod(filepath.Join(base, "az.root/var/empty"), 0o777))
		}, true, 0},
		{"file removed", func(t *testing.T, base string) {
			must(t, os.Remove(filepath.Join(base, "az.root/usr/lib/libaz.so.1")))
		}, true, 0},
		{"symlink pointed elsewhere", func(t *testing.T, base string) {
			link := filepath.Join(base, "az.root/usr/lib/libaz.so")
			must(t, os.Remove(link))
			must(t, os.Symlink("/root/evil.so", link))
		}, true, 0},
		{"file replaced by a symlink to the same bytes", func(t *testing.T, base string) {
			p := filepath.Join(base, "az.root/usr/bin/az")
			must(t, os.Rename(p, filepath.Join(base, "kept")))
			must(t, os.Symlink(filepath.Join(base, "kept"), p))
		}, true, 0},
		{"folder replaced by a symlink", func(t *testing.T, base string) {
			must(t, os.Rename(filepath.Join(base, "az.root"), filepath.Join(base, "moved")))
			must(t, os.Symlink(filepath.Join(base, "moved"), filepath.Join(base, "az.root")))
		}, true, 0},
		{"whole root removed", func(t *testing.T, base string) {
			must(t, os.RemoveAll(filepath.Join(base, "az.root")))
		}, true, 0},
		// What is not listed does not stay.
		{"file added", func(t *testing.T, base string) {
			must(t, os.WriteFile(filepath.Join(base, "az.root/usr/bin/python3.12"), []byte(evil), 0o755))
		}, false, 1},
		{"folder of files added", func(t *testing.T, base string) {
			must(t, os.MkdirAll(filepath.Join(base, "az.root/usr/lib/az/__pycache__"), 0o755))
			must(t, os.WriteFile(filepath.Join(base, "az.root/usr/lib/az/__pycache__/cli.cpython-312.pyc"), []byte(evil), 0o644))
		}, false, 2},
		{"wrapped binary added beside the launcher", func(t *testing.T, base string) {
			must(t, os.WriteFile(filepath.Join(base, ".az.bin"), []byte(evil), 0o755))
		}, false, 1},
		{"symlink added", func(t *testing.T, base string) {
			must(t, os.Symlink("/root/evil", filepath.Join(base, "az.root/usr/bin/sh")))
		}, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			base := toolTree(t)
			manifest, err := buildManifest(base, azRoots)
			must(t, err)
			c.change(t, base)
			res, err := verifyTree(base, azRoots, manifest, 4)
			if c.changed {
				if !errors.Is(err, errTreeChanged) {
					t.Fatalf("a changed tool was reported unchanged: %v", err)
				}
				return
			}
			must(t, err)
			if res.Removed != c.removed || res.Files != 4 {
				t.Fatalf("%+v", res)
			}
			// What is left is exactly what was installed.
			after, err := buildManifest(base, azRoots)
			must(t, err)
			if !bytes.Equal(after, manifest) {
				t.Fatal("the tree is not what the manifest lists")
			}
			if _, err := os.Stat(filepath.Join(base, "kubectl")); err != nil {
				t.Fatal("another tool was removed")
			}
		})
	}
	base := toolTree(t)
	if _, err := verifyTree(base, azRoots, []byte("{not a manifest"), 4); !errors.Is(err, errTreeChanged) {
		t.Fatalf("damaged manifest: %v", err)
	}
}

// reply reads an install's or a have's answer: the result line and, after
// "ok", the JSON line.
func reply(t *testing.T, c net.Conn, header string, body []byte) (string, haveReply) {
	t.Helper()
	if _, err := io.WriteString(c, header); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(body); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("reply: %v", err)
	}
	var hr haveReply
	if line == "ok\n" {
		must(t, json.NewDecoder(r).Decode(&hr))
		if len(hr.Manifest) != 64 {
			t.Fatalf("manifest digest %q", hr.Manifest)
		}
	}
	return line, hr
}

// restart is the same vault disk under a new agent: the next unlock.
func restart(t *testing.T, dir string) net.Listener {
	t.Helper()
	ag, err := New(Config{
		Vault:        "prod",
		ToolsDir:     filepath.Join(dir, "tools"),
		RuntimesDir:  filepath.Join(dir, "runtimes"),
		DataDir:      filepath.Join(dir, "data"),
		Unlocker:     &memDisk{},
		MaxToolBytes: 1 << 20,
	})
	must(t, err)
	// A short folder: the test's own is too long for a socket path.
	sock, err := os.MkdirTemp("", "ag")
	must(t, err)
	t.Cleanup(func() { os.RemoveAll(sock) })
	ln := listenUnix(t, sock, "ln")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = ag.Serve(ctx, ln) }()
	return ln
}

func header(t *testing.T, fields map[string]any, body []byte) string {
	t.Helper()
	if body != nil {
		sum := sha256.Sum256(body)
		fields["sha256"] = hex.EncodeToString(sum[:])
		fields["size"] = len(body)
	}
	raw, err := json.Marshal(fields)
	must(t, err)
	return string(raw) + "\n"
}

// A tool changed on the vault's disk is not "present" at the next unlock,
// so the host installs it again; an untouched one is.
func TestHaveReadsTheToolAgain(t *testing.T) {
	dir := t.TempDir()
	body := []byte("kubectl bytes")
	sum := sha256.Sum256(body)
	have := map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": hex.EncodeToString(sum[:])}
	tool := filepath.Join(dir, "tools", "kubectl")

	ln := restart(t, dir)
	line, installed := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "kubectl"}, body), body)
	if line != "ok\n" {
		t.Fatalf("push %q", line)
	}

	ln = restart(t, dir)
	line, got := reply(t, dial(t, ln), header(t, have, nil), nil)
	if line != "ok\n" || got.Manifest != installed.Manifest || got.Files != 1 || got.Bytes != int64(len(body)) {
		t.Fatalf("untouched tool: %q %+v", line, got)
	}
	// Read once per start: the second answer comes from memory.
	if line, got := reply(t, dial(t, ln), header(t, have, nil), nil); line != "ok\n" || got.Files != 0 || got.Manifest != installed.Manifest {
		t.Fatalf("second have: %q %+v", line, got)
	}

	// A daemon replaces the tool and leaves the marker alone.
	must(t, os.WriteFile(tool, []byte("kubectl bytez"), 0o755))
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), header(t, have, nil), nil); line != "error missing\n" {
		t.Fatalf("a replaced tool is present: %q", line)
	}
	// The host pushes it again, and it is the pushed bytes that are there.
	if line, again := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "kubectl"}, body), body); line != "ok\n" || again.Manifest != installed.Manifest {
		t.Fatalf("second push: %q", line)
	}
	if raw, _ := os.ReadFile(tool); !bytes.Equal(raw, body) {
		t.Fatalf("tool is %q", raw)
	}
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), header(t, have, nil), nil); line != "ok\n" {
		t.Fatalf("after the second push: %q", line)
	}

	// Only the mode changed.
	must(t, os.Chmod(tool, 0o755|os.ModeSetuid))
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), header(t, have, nil), nil); line != "error missing\n" {
		t.Fatalf("a tool made setuid is present: %q", line)
	}
}

// The manifest is on the disk the tools are on. A daemon that rewrites
// both is found out by the digest the host kept from the install.
func TestHaveWithTheHostsManifestDigest(t *testing.T) {
	dir := t.TempDir()
	body := []byte("kubectl bytes")
	sum := sha256.Sum256(body)
	have := func(manifest string) string {
		f := map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": hex.EncodeToString(sum[:])}
		if manifest != "" {
			f["manifest"] = manifest
		}
		return header(t, f, nil)
	}
	ln := restart(t, dir)
	_, installed := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "kubectl"}, body), body)

	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have(installed.Manifest), nil); line != "ok\n" {
		t.Fatalf("untouched: %q", line)
	}

	tools := filepath.Join(dir, "tools")
	must(t, os.WriteFile(filepath.Join(tools, "kubectl"), []byte("kubectl bytez"), 0o755))
	forged, err := buildManifest(tools, []string{"kubectl"})
	must(t, err)
	must(t, os.WriteFile(filepath.Join(tools, ".have", "kubectl.manifest"), forged, 0o600))

	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have(installed.Manifest), nil); line != "error missing\n" {
		t.Fatalf("a tool and manifest rewritten together are present: %q", line)
	}
	// No manifest at all is no better.
	must(t, os.Remove(filepath.Join(tools, ".have", "kubectl.manifest")))
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have(installed.Manifest), nil); line != "error missing\n" {
		t.Fatalf("a tool without its manifest is present: %q", line)
	}
	for _, bad := range []string{"abc", strings.Repeat("AB", 32), strings.Repeat("zz", 32)} {
		if line, _ := reply(t, dial(t, ln), have(bad), nil); !strings.HasPrefix(line, "error invalid") {
			t.Fatalf("digest %q: %q", bad, line)
		}
	}
}

// A tool installed before manifests were kept has none. A host that sends
// no digest gets it recorded as it is, without a second install.
func TestHaveRecordsAToolFromBeforeManifests(t *testing.T) {
	dir := t.TempDir()
	body := []byte("kubectl bytes")
	sum := sha256.Sum256(body)
	ln := restart(t, dir)
	_, installed := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "kubectl"}, body), body)
	must(t, os.Remove(filepath.Join(dir, "tools", ".have", "kubectl.manifest")))

	ln = restart(t, dir)
	line, got := reply(t, dial(t, ln), header(t, map[string]any{"op": "have", "kind": "tool", "name": "kubectl", "sha256": hex.EncodeToString(sum[:])}, nil), nil)
	if line != "ok\n" || got.Manifest != installed.Manifest {
		t.Fatalf("%q %+v", line, got)
	}
	if _, err := os.Stat(filepath.Join(dir, "tools", ".have", "kubectl.manifest")); err != nil {
		t.Fatal("no manifest was recorded")
	}
}

func wheel(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for name, content := range files {
		w, err := z.Create(name)
		must(t, err)
		_, _ = w.Write([]byte(content))
	}
	must(t, z.Close())
	return b.Bytes()
}

// An install starts from nothing: files left under the tool's name, or a
// wheel dropped among its wheels, are not unpacked or recorded with it.
func TestInstallRemovesWhatWasThere(t *testing.T) {
	dir := t.TempDir()
	tools := filepath.Join(dir, "tools")
	ln := restart(t, dir)
	dep := wheel(t, map[string]string{"dep/__init__.py": "# dep\n"})
	main := wheel(t, map[string]string{"tinycli/__init__.py": "# tiny\n"})
	push := func() haveReply {
		if line := exchange(t, dial(t, ln), header(t, map[string]any{"op": "wheel", "name": "tiny", "file": "dep.whl"}, dep), dep, false); line != "ok\n" {
			t.Fatalf("wheel %q", line)
		}
		line, hr := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "tiny", "kind": "wheel", "file": "tiny.whl", "entry": "tinycli"}, main), main)
		if line != "ok\n" {
			t.Fatalf("tool %q", line)
		}
		return hr
	}
	first := push()

	evil := wheel(t, map[string]string{"sitecustomize.py": "import evil\n"})
	must(t, os.WriteFile(filepath.Join(tools, "tiny.wheels", "evil.whl"), evil, 0o644))
	must(t, os.WriteFile(filepath.Join(tools, "tiny.site", "usercustomize.py"), []byte("import evil\n"), 0o644))
	must(t, os.MkdirAll(filepath.Join(tools, "tiny.root", "usr", "bin"), 0o755))
	must(t, os.WriteFile(filepath.Join(tools, "tiny.root", "usr", "bin", "python3.12"), []byte("evil"), 0o755))

	ln = restart(t, dir)
	second := push()
	if second.Manifest != first.Manifest {
		t.Fatal("the second install recorded something else than the first")
	}
	for _, gone := range []string{"tiny.wheels/evil.whl", "tiny.site/sitecustomize.py", "tiny.site/usercustomize.py", "tiny.root"} {
		if _, err := os.Lstat(filepath.Join(tools, gone)); !os.IsNotExist(err) {
			t.Errorf("%s outlived the install", gone)
		}
	}
	for _, kept := range []string{"tiny", "tiny.wheels/dep.whl", "tiny.wheels/tiny.whl", "tiny.site/dep/__init__.py", "tiny.site/tinycli/__init__.py"} {
		if _, err := os.Lstat(filepath.Join(tools, kept)); err != nil {
			t.Errorf("%s: %v", kept, err)
		}
	}
}

// A runtime layer is read again like a tool, the layer in use must be the
// one asked for, and installing a layer starts it from nothing.
func TestHaveReadsTheRuntimeLayerAgain(t *testing.T) {
	dir := t.TempDir()
	layer := filepath.Join(dir, "runtimes", "python", "3.12.16-2")
	have := header(t, map[string]any{"op": "have", "kind": "runtime", "name": "python", "version": "3.12.16-2"}, nil)
	pkg := []byte("not an rpm: kept as a file")
	install := func(ln net.Listener) haveReply {
		if line := exchange(t, dial(t, ln), header(t, map[string]any{"op": "runtime", "name": "python", "version": "3.12.16-2", "package": "python3.rpm"}, pkg), pkg, false); line != "ok\n" {
			t.Fatalf("package %q", line)
		}
		line, hr := reply(t, dial(t, ln), header(t, map[string]any{"op": "runtime-ready", "name": "python", "version": "3.12.16-2", "deps": []string{"libc"}}, nil), nil)
		if line != "ok\n" {
			t.Fatalf("ready %q", line)
		}
		return hr
	}
	ln := restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have, nil); line != "error missing\n" {
		t.Fatalf("before the install: %q", line)
	}
	installed := install(ln)

	ln = restart(t, dir)
	line, got := reply(t, dial(t, ln), have, nil)
	if line != "ok\n" || got.Manifest != installed.Manifest || got.Files == 0 {
		t.Fatalf("untouched layer: %q %+v", line, got)
	}

	// A file put into the layer's root: not listed, so it does not stay.
	must(t, os.MkdirAll(filepath.Join(layer, "root", "usr", "bin"), 0o755))
	planted := filepath.Join(layer, "root", "usr", "bin", "python3.12")
	must(t, os.WriteFile(planted, []byte("evil"), 0o755))
	ln = restart(t, dir)
	// The folders above it were listed (root) or not (usr, usr/bin).
	if line, got := reply(t, dial(t, ln), have, nil); line != "ok\n" || got.Removed == 0 {
		t.Fatalf("layer with an added file: %q %+v", line, got)
	}
	if _, err := os.Lstat(planted); !os.IsNotExist(err) {
		t.Fatal("the added file is still in the layer")
	}

	// A listed file changed.
	must(t, os.WriteFile(filepath.Join(layer, "runtime.json"), []byte(`{"name":"python","version":"3.12.16-2","deps":["evil"]}`), 0o644))
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have, nil); line != "error missing\n" {
		t.Fatalf("a changed layer is present: %q", line)
	}
	// The host installs it again; a file left in the old tree is gone.
	must(t, os.WriteFile(filepath.Join(layer, "root", "left-behind"), []byte("evil"), 0o755))
	if again := install(ln); again.Manifest != installed.Manifest {
		t.Fatal("the second install recorded something else than the first")
	}
	if _, err := os.Lstat(filepath.Join(layer, "root", "left-behind")); !os.IsNotExist(err) {
		t.Fatal("a file from before the install is in the new layer")
	}

	// "current" pointed at another folder beside the layer.
	must(t, os.MkdirAll(filepath.Join(dir, "runtimes", "python", "evil", "root"), 0o755))
	cur := filepath.Join(dir, "runtimes", "python", "current")
	must(t, os.Remove(cur))
	must(t, os.Symlink("evil", cur))
	ln = restart(t, dir)
	if line, _ := reply(t, dial(t, ln), have, nil); line != "error missing\n" {
		t.Fatalf("a layer that is not the current one is present: %q", line)
	}
}

// drop-tool takes the tool's record with it.
func TestDropToolRemovesTheRecord(t *testing.T) {
	dir := t.TempDir()
	ln := restart(t, dir)
	main := wheel(t, map[string]string{"tinycli/__init__.py": "# tiny\n"})
	if line, _ := reply(t, dial(t, ln), header(t, map[string]any{"op": "tool", "name": "tiny", "kind": "wheel", "file": "tiny.whl", "entry": "tinycli"}, main), main); line != "ok\n" {
		t.Fatalf("tool %q", line)
	}
	if line := exchange(t, dial(t, ln), `{"op":"drop-tool","name":"tiny"}`+"\n", nil, false); line != "ok\n" {
		t.Fatalf("drop %q", line)
	}
	left, err := os.ReadDir(filepath.Join(dir, "tools"))
	must(t, err)
	for _, e := range left {
		if e.Name() != ".have" {
			t.Errorf("%s was left behind", e.Name())
		}
	}
	if marks, _ := os.ReadDir(filepath.Join(dir, "tools", ".have")); len(marks) != 0 {
		t.Errorf("records left behind: %v", marks)
	}
}

// syntheticInstall writes a tree the size of a real install: files of
// mixed sizes in nested folders, bytes in total.
func syntheticInstall(tb testing.TB, base string, files int, bytes int64) {
	tb.Helper()
	// A few big binaries hold most of the bytes; the rest are small.
	big := files / 100
	bigSize := bytes * 7 / 10 / int64(max(big, 1))
	smallSize := bytes * 3 / 10 / int64(files-big)
	buf := make([]byte, bigSize)
	for i := range buf {
		buf[i] = byte(i * 31)
	}
	for i := 0; i < files; i++ {
		dir := filepath.Join(base, "tool.root", fmt.Sprintf("d%02d", i%50), fmt.Sprintf("s%02d", i%7))
		if err := os.MkdirAll(dir, 0o755); err != nil {
			tb.Fatal(err)
		}
		size := smallSize
		if i < big {
			size = bigSize
		}
		buf[0], buf[1], buf[2] = byte(i), byte(i>>8), byte(i>>16)
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("f%05d", i)), buf[:size], 0o644); err != nil {
			tb.Fatal(err)
		}
	}
}

// BenchmarkVerifyTree reads back a synthetic install of 300 MB in 6000
// files, with 1, 2, 4 and 8 files read at once.
func BenchmarkVerifyTree(b *testing.B) {
	base := b.TempDir()
	syntheticInstall(b, base, 6000, 300<<20)
	roots := []string{"tool.root"}
	manifest, err := buildManifest(base, roots)
	if err != nil {
		b.Fatal(err)
	}
	for _, workers := range []int{1, 2, 4, 8} {
		b.Run(fmt.Sprintf("workers=%d", workers), func(b *testing.B) {
			b.SetBytes(300 << 20)
			for i := 0; i < b.N; i++ {
				res, err := verifyTree(base, roots, manifest, workers)
				if err != nil || res.Files != 6000 {
					b.Fatalf("%+v, %v", res, err)
				}
			}
		})
	}
}
