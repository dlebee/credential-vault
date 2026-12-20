//go:build vmtest && darwin && cgo

package toolcheck

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/vz"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/manifest"
	"github.com/dlebee/credential-vault/spec/wire"
)

func TestVaultOfficialChecks(t *testing.T) {
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	root := filepath.Clean(filepath.Join(filepath.Dir(file), "..", ".."))
	images := filepath.Join(root, "apps", "macos", "images", "out")
	if _, err := os.Stat(filepath.Join(images, "initramfs.gz")); err != nil {
		t.Fatalf("no vault images: %v", err)
	}
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	h := vz.New(vz.Config{Images: images, LogDir: dir, DiskBytes: 4 << 30})
	spec := vm.Spec{
		Vault:    "tools",
		MemoryMB: 2048,
		CPUs:     2,
		DiskPath: filepath.Join(dir, "disk.img"),
		DiskKey:  key,
	}
	got, err := h.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	m := got
	ln, err := m.Listen(vm.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go acceptClose(ln)

	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if err := m.Start(ctx); err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	defer func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 8*time.Second)
		_ = m.Stop(stopCtx)
		stopCancel()
	}()

	ids := []string{"kubernetes", "azure-cli", "github-cli", "git", "digitalocean", "linode"}
	arch := runtime.GOARCH
	installed := map[string]bool{}
	for _, id := range ids {
		raw, err := os.ReadFile(filepath.Join(root, "plugins", id, "cvplugin.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		mf, err := manifest.Parse(raw)
		if err != nil {
			t.Fatal(err)
		}
		include := map[string]bool{}
		for name, tool := range mf.Tools {
			if tool.Optional {
				include[name] = true
			}
		}
		if err := pushRuntimes(ctx, t, m, mf, arch, root, installed); err != nil {
			dumpConsole(t, dir)
			t.Fatalf("runtimes %s: %v", id, err)
		}
		lock, err := resolver.Resolve(ctx, mf, arch, resolver.Options{IncludeOptional: include})
		if err != nil {
			t.Fatalf("resolve %s: %v", id, err)
		}
		for _, tool := range lock.Tools {
			if err := pushTool(ctx, t, m, mf, id, tool); err != nil {
				dumpConsole(t, dir)
				t.Fatalf("push %s: %v", tool.Name, err)
			}
			out, err := Run(ctx, m, "tools", mf.Tools[tool.Name].Check)
			if err != nil {
				dumpConsole(t, dir)
				t.Fatalf("check %s: %v (%s)", tool.Name, err, out)
			}
			t.Logf("%s %s: %s", tool.Name, tool.Version, out)
		}
	}
}

func acceptClose(ln net.Listener) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		_ = c.Close()
	}
}

func dumpConsole(t *testing.T, dir string) {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, "*.console.log"))
	if len(matches) == 0 {
		t.Logf("console: no log in %s", dir)
		return
	}
	f, err := os.Open(matches[0])
	if err != nil {
		t.Logf("console: %v", err)
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t.Logf("console| %s", sc.Text())
	}
}

func pushRuntimes(ctx context.Context, t *testing.T, m vm.Machine, mf *manifest.Manifest, arch, root string, installed map[string]bool) error {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(root, "core", "engine", "runtimes.json"))
	if err != nil {
		return err
	}
	var layers []struct {
		Name     string   `json:"name"`
		Version  string   `json:"version"`
		Deps     []string `json:"deps"`
		Post     []string `json:"post"`
		Packages map[string][]struct {
			Name   string `json:"name"`
			URL    string `json:"url"`
			SHA256 string `json:"sha256"`
			Size   int64  `json:"size"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &layers); err != nil {
		return err
	}
	need := map[string]bool{}
	var add func(string)
	add = func(name string) {
		if need[name] {
			return
		}
		need[name] = true
		for _, layer := range layers {
			if layer.Name == name {
				for _, d := range layer.Deps {
					add(d)
				}
			}
		}
	}
	for _, name := range mf.Runtimes {
		add(name)
	}
	for _, layer := range layers {
		if !need[layer.Name] || installed[layer.Name] {
			continue
		}
		for _, pkg := range layer.Packages[arch] {
			body, err := download(ctx, pkg.URL, pkg.SHA256, pkg.Size)
			if err != nil {
				return err
			}
			if err := push(ctx, m, "runtime", map[string]any{
				"name": layer.Name, "version": layer.Version, "package": filepath.Base(pkg.URL),
			}, body); err != nil {
				return err
			}
		}
		c, err := m.Dial(ctx, agent.DefaultVsockPort)
		if err != nil {
			return err
		}
		req, _ := json.Marshal(map[string]any{
			"op": "runtime-ready", "name": layer.Name, "version": layer.Version, "deps": layer.Deps, "post": layer.Post,
		})
		_, _ = c.Write(append(req, '\n'))
		err = wire.ReadReply(c)
		c.Close()
		if err != nil {
			return err
		}
		installed[layer.Name] = true
	}
	return nil
}

func pushTool(ctx context.Context, t *testing.T, m vm.Machine, mf *manifest.Manifest, plugin string, tool resolver.Locked) error {
	t.Helper()
	dir := t.TempDir()
	for _, extra := range tool.Files {
		dst := filepath.Join(dir, extra.Name)
		if err := resolver.FetchFile(ctx, extra, dst); err != nil {
			return err
		}
		body, err := os.ReadFile(dst)
		if err != nil {
			return err
		}
		if err := push(ctx, m, "wheel", map[string]any{"name": tool.Name, "file": extra.Name}, body); err != nil {
			return err
		}
	}
	dst := filepath.Join(dir, tool.Name)
	if err := resolver.Fetch(ctx, tool, dst); err != nil {
		return err
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		return err
	}
	fields := map[string]any{
		"name": tool.Name, "kind": tool.Kind, "member": tool.Member,
		"entry": tool.Entry, "plugin": plugin, "version": tool.Version,
	}
	if spec, ok := mf.Tools[tool.Name]; ok && spec.Launcher != nil {
		fields["launcher"] = map[string]any{"env": spec.Launcher.Env, "exec": spec.Launcher.Exec}
	}
	if tool.Kind == "wheel" {
		fields["file"] = filepath.Base(tool.URL)
	}
	return push(ctx, m, "tool", fields, body)
}

func push(ctx context.Context, m vm.Machine, op string, fields map[string]any, body []byte) error {
	c, err := m.Dial(ctx, agent.DefaultVsockPort)
	if err != nil {
		return err
	}
	defer c.Close()
	if deadline, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(deadline)
	}
	sum := sha256.Sum256(body)
	fields["op"] = op
	fields["sha256"] = hex.EncodeToString(sum[:])
	fields["size"] = len(body)
	req, _ := json.Marshal(fields)
	if _, err := c.Write(append(req, '\n')); err != nil {
		return err
	}
	if _, err := c.Write(body); err != nil {
		return err
	}
	return wire.ReadReply(c)
}

func download(ctx context.Context, rawURL, want string, size int64) ([]byte, error) {
	dst := filepath.Join(os.TempDir(), "cv-rt-"+hex.EncodeToString([]byte(rawURL))[:16])
	if err := resolver.FetchFile(ctx, resolver.LockedFile{Name: "pkg.rpm", URL: rawURL, SHA256: want, Size: size}, dst); err != nil {
		return nil, err
	}
	defer os.Remove(dst)
	return os.ReadFile(dst)
}
