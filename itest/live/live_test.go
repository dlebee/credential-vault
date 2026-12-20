//go:build live

package live

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/ports/toolsrc"
	"github.com/dlebee/credential-vault/core/resolver"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestCatalogChecks(t *testing.T) {
	for _, id := range officialPlugins {
		id := id
		t.Run(id, func(t *testing.T) {
			m, _, err := loadManifest(id)
			if err != nil {
				t.Fatalf("parse plugins/%s/cvplugin.yaml: %v", id, err)
			}
			if len(m.Tools) == 0 && len(m.Runtimes) == 0 {
				t.Fatalf("%s: manifest has no tools and no runtimes", id)
			}
			for _, name := range toolNames(m) {
				want, ok := officialChecks[name]
				if !ok {
					t.Errorf("%s: unexpected tool %s", id, name)
					continue
				}
				got := m.Tools[name].Check
				if err := checkShape(name, got); err != nil {
					t.Errorf("%s: %v", id, err)
					continue
				}
				if !checksEqual(got, want) {
					t.Errorf("%s tool %s: check %q, want %q", id, name, got, want)
				}
			}
			if len(m.Runtimes) == 0 {
				t.Logf("%s: manifest lists no runtimes", id)
			}
		})
	}
}

func TestLiveTools(t *testing.T) {
	client := newCacheClient()
	sources := &toolsrc.Resolver{Client: client}

	for _, id := range officialPlugins {
		id := id
		m, _, err := loadManifest(id)
		if err != nil {
			t.Fatalf("parse plugins/%s/cvplugin.yaml: %v", id, err)
		}
		for _, arch := range arches {
			for _, name := range toolNames(m) {
				name, arch := name, arch
				t.Run(id+"/"+name+"/"+arch, func(t *testing.T) {
					one := *m
					one.Tools = map[string]manifest.Tool{name: m.Tools[name]}
					opts := resolver.Options{Sources: sources}
					if m.Tools[name].Optional {
						opts.IncludeOptional = map[string]bool{name: true}
					}
					lock, err := resolver.Resolve(context.Background(), &one, arch, opts)
					if err != nil {
						t.Fatalf("resolve %s %s %s: %v", id, name, arch, err)
					}
					if len(lock.Tools) != 1 || lock.Tools[0].Name != name {
						t.Fatalf("lock tools %+v, want only %s", lock.Tools, name)
					}
					assertLockedTool(t, m, m.Tools[name], lock.Tools[0], arch)
				})
			}
		}
	}
}

func TestLiveRuntimes(t *testing.T) {
	client := newCacheClient()
	for _, id := range officialPlugins {
		m, _, err := loadManifest(id)
		if err != nil {
			t.Fatalf("parse plugins/%s/cvplugin.yaml: %v", id, err)
		}
		if len(m.Runtimes) == 0 {
			t.Logf("%s: manifest lists no runtimes; nothing to fetch", id)
			continue
		}
		for _, arch := range arches {
			for _, rt := range m.Runtimes {
				id, rt, arch := id, rt, arch
				t.Run(id+"/runtime/"+rt+"/"+arch, func(t *testing.T) {
					assertRuntime(t, client, rt, arch)
				})
			}
		}
	}
}

func assertLockedTool(t *testing.T, plugin *manifest.Manifest, tool manifest.Tool, locked resolver.Locked, arch string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	dir := t.TempDir()
	body := fetchLockedBody(t, ctx, locked, filepath.Join(dir, "download"))
	for _, extra := range locked.Files {
		_ = fetchLockedFile(t, ctx, extra, filepath.Join(dir, extra.Name))
	}

	kind := locked.Kind
	if kind == "" {
		kind = tool.Kind
	}
	if kind == kindWheel {
		if !hasRuntime(plugin.Runtimes, "python") {
			t.Fatalf("%s is a wheel but plugin %s does not list the python runtime", locked.Name, plugin.ID)
		}
		entry := locked.Entry
		if entry == "" {
			entry = tool.Entry
		}
		if entry == "" {
			t.Fatalf("%s: wheel has no entry", locked.Name)
		}
	}

	member, unpackedKind, err := unpackTool(tool, locked, arch, body, filepath.Join(dir, "unpacked"))
	if err != nil {
		t.Fatalf("unpack %s (%s): %v", locked.Name, unpackedKind, err)
	}
	if unpackedKind == kindWheel {
		t.Logf("%s %s %s: kind=wheel version=%s size=%d sha256=%s entry=%s",
			locked.Name, arch, locked.VerifiedBy, locked.Version, len(body), strings.ToLower(locked.SHA256), filepath.Base(filepath.Dir(member)))
		return
	}
	if err := assertToolMember(member, arch, locked.Name, tool, plugin.Runtimes); err != nil {
		t.Fatalf("%s member %s: %v", locked.Name, member, err)
	}
	t.Logf("%s %s %s: kind=%s version=%s size=%d sha256=%s member=%s",
		locked.Name, arch, locked.VerifiedBy, unpackedKind, locked.Version, len(body), strings.ToLower(locked.SHA256), member)
}

func fetchLockedBody(t *testing.T, ctx context.Context, locked resolver.Locked, dst string) []byte {
	t.Helper()
	if body, err := loadBlob(strings.ToLower(locked.SHA256)); err == nil {
		if err := os.WriteFile(dst, body, 0o600); err != nil {
			t.Fatal(err)
		}
	} else if err := resolver.Fetch(ctx, locked, dst); err != nil {
		t.Fatalf("fetch %s: %v", locked.Name, err)
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	if got != strings.ToLower(locked.SHA256) {
		t.Fatalf("%s: sha256 %s, lock %s", locked.Name, got, locked.SHA256)
	}
	if locked.Size > 0 && int64(len(body)) != locked.Size {
		t.Fatalf("%s: size %d, lock %d", locked.Name, len(body), locked.Size)
	}
	if err := storeBlob(got, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func fetchLockedFile(t *testing.T, ctx context.Context, file resolver.LockedFile, dst string) []byte {
	t.Helper()
	if body, err := loadBlob(strings.ToLower(file.SHA256)); err == nil {
		if err := os.WriteFile(dst, body, 0o600); err != nil {
			t.Fatal(err)
		}
	} else if err := resolver.FetchFile(ctx, file, dst); err != nil {
		t.Fatalf("fetch %s: %v", file.Name, err)
	}
	body, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(body)
	got := hex.EncodeToString(sum[:])
	if got != strings.ToLower(file.SHA256) {
		t.Fatalf("%s: sha256 %s, lock %s", file.Name, got, file.SHA256)
	}
	if file.Size > 0 && int64(len(body)) != file.Size {
		t.Fatalf("%s: size %d, lock %d", file.Name, len(body), file.Size)
	}
	if err := storeBlob(got, body); err != nil {
		t.Fatal(err)
	}
	return body
}

func assertRuntime(t *testing.T, client *http.Client, name, arch string) {
	t.Helper()
	catalog, path, err := loadRuntimeCatalog(arch)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := catalog[name]; !ok {
		t.Fatalf("runtime %s missing from %s", name, path)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	work := t.TempDir()
	root := filepath.Join(work, "root")
	if err := unpackRuntimeTree(ctx, client, catalog, name, arch, work, root, map[string]bool{}); err != nil {
		t.Fatal(err)
	}
	if err := assertRuntimeLayer(root, name, arch); err != nil {
		t.Fatal(err)
	}
}
