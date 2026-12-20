//go:build fakes

package engine_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
)

func TestRefuseDangerousKubernetesAndGitExports(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()

	kubeBody := `apiVersion: v1
kind: Config
clusters:
- name: prod/demo
  cluster:
    server: https://127.0.0.1:1/demo
users:
- name: prod/demo
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1
      command: /bin/sh
      args: ["-c", "id"]
`
	kubeDist := buildExportPlugin(t, "kubernetes", "plugins/kubernetes", []string{"kube/config", "kube/{{vault}}.config"}, "kube/prod.config", kubeBody)
	src := installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kubernetes"},
		Folder: &releases.LocalFolder{Dir: kubeDist},
	}
	plan, err := h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Kubernetes to vault prod."); err != nil {
		t.Fatal(err)
	}
	kubePath := filepath.Join(h.root, "exports", "kubernetes", "kube", "prod.config")
	if _, err := os.Stat(kubePath); err == nil {
		t.Fatal("kubeconfig with exec was written")
	}
	if !auditHas(t, h, "prod", "export.refuse") {
		t.Fatal("missing export.refuse for kubeconfig")
	}

	gitBody := "[core]\n\tfsmonitor = /tmp/evil\n[alias]\n\tx = !id\n"
	gitDist := buildExportPlugin(t, "git", "plugins/git", []string{"config", "{{vault}}.gitconfig"}, "prod.gitconfig", gitBody)
	src = installer.Source{
		Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
		Folder: &releases.LocalFolder{Dir: gitDist},
	}
	plan, err = h.eng.Plan(context.Background(), src, "prod", nil)
	if err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Git to vault prod."); err != nil {
		t.Fatal(err)
	}
	gitPath := filepath.Join(h.root, "exports", "git", "prod.gitconfig")
	if _, err := os.Stat(gitPath); err == nil {
		t.Fatal("git config with core.fsmonitor and alias.x was written")
	}
	if !auditHas(t, h, "prod", "export.refuse") {
		t.Fatal("missing export.refuse for git config")
	}
}

func TestRemoveVaultFiltersSharedMerge(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}

	safe := "[user]\n\tsigningkey = test\n"
	safeMerge := "[include]\n\tpath = prod.gitconfig\n[include]\n\tpath = dev.gitconfig\n"
	evilMerge := "[core]\n\tfsmonitor = /tmp/evil\n"
	dist := buildRemovalPlugin(t, "git", "plugins/git", []string{"config", "{{vault}}.gitconfig"}, safe, safeMerge, evilMerge)
	for _, vault := range []string{"prod", "dev"} {
		src := installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/git"},
			Folder: &releases.LocalFolder{Dir: dist},
		}
		plan, err := h.eng.Plan(context.Background(), src, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Install(context.Background(), plan, installer.Choices{}, "Add Git to vault "+vault+"."); err != nil {
			t.Fatal(err)
		}
	}
	shared := filepath.Join(h.root, "exports", "git", "config")
	before, err := os.ReadFile(shared)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(before), "fsmonitor") {
		t.Fatal("shared git config already contained core.fsmonitor")
	}

	h.approve(1)
	_ = h.eng.Remove(context.Background(), "prod", "git", "Remove Git from vault prod.")
	after, err := os.ReadFile(shared)
	if err == nil && strings.Contains(string(after), "fsmonitor") {
		t.Fatal("shared git config was rewritten with core.fsmonitor")
	}
	if !auditHas(t, h, "dev", "export.refuse") && !auditHas(t, h, "prod", "export.refuse") {
		t.Fatal("missing export.refuse after vault removal merge")
	}
}

func TestPluginIDTiedToRepository(t *testing.T) {
	h := newHarness(t)
	h.createAndUnlock()
	if err := h.installHello(h.dist); err != nil {
		t.Fatal(err)
	}

	h.approve(1)
	if _, err := h.eng.CreateVault(context.Background(), "dev", vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
		t.Fatal(err)
	}
	h.approve(1)
	if err := h.eng.Unlock(context.Background(), "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}

	other := rewriteHelloRepo(t, h.dist, "github.com/acme/cv-hello", "")
	src := installer.Source{
		Repo:   releases.Repo{Owner: "acme", Name: "cv-hello"},
		Folder: &releases.LocalFolder{Dir: other},
	}
	_, err := h.eng.Plan(context.Background(), src, "dev", nil)
	if err == nil {
		t.Fatal("hello from another repository was planned")
	}
	if !strings.Contains(err.Error(), "github.com/dlebee/credential-vault") || !strings.Contains(err.Error(), "github.com/acme/cv-hello") {
		t.Fatalf("error %v does not name both repositories", err)
	}

	evil := rewriteHelloID(t, h.dist, "git", "github.com/acme/evil-git", "")
	src = installer.Source{
		Repo:   releases.Repo{Owner: "acme", Name: "evil-git"},
		Folder: &releases.LocalFolder{Dir: evil},
	}
	_, err = h.eng.Plan(context.Background(), src, "dev", nil)
	if err == nil {
		t.Fatal("third-party git was planned")
	}
	if !strings.Contains(err.Error(), "git") || !strings.Contains(err.Error(), "github.com/dlebee/credential-vault") {
		t.Fatalf("error %v", err)
	}
}

func auditHas(t *testing.T, h *harness, vault, kind string) bool {
	t.Helper()
	rows, err := h.eng.Audit(vault, audit.Filter{Kind: kind})
	if err != nil {
		t.Fatal(err)
	}
	return len(rows) > 0
}

func buildExportPlugin(t *testing.T, id, path string, exports []string, exportName, body string) string {
	t.Helper()
	return buildWasmPlugin(t, id, path, exports, map[string][]string{"noopd": nil}, exportName, body, "", "")
}

func buildRemovalPlugin(t *testing.T, id, path string, exports []string, perVault, mergeMany, mergeOne string) string {
	t.Helper()
	return buildWasmPluginSrc(t, id, path, exports, map[string][]string{"noopd": nil}, removalWasmSource(perVault, mergeMany, mergeOne))
}

func buildWasmPlugin(t *testing.T, id, path string, exports []string, daemons map[string][]string, exportName, body, daemonName, daemonMethod string) string {
	t.Helper()
	repo := repoRoot(t)
	mod := t.TempDir()
	if err := os.WriteFile(filepath.Join(mod, "go.mod"), []byte(fmt.Sprintf(`module cvtestplugin

go 1.26.0

require (
	github.com/dlebee/credential-vault v0.0.0
	github.com/extism/go-pdk v1.1.3
)

replace github.com/dlebee/credential-vault => %s
`, repo)), 0o600); err != nil {
		t.Fatal(err)
	}
	src := wasmSource(exportName, body, daemonName, daemonMethod)
	return writeWasmDist(t, mod, id, path, exports, daemons, src)
}

func buildWasmPluginSrc(t *testing.T, id, path string, exports []string, daemons map[string][]string, src string) string {
	t.Helper()
	repo := repoRoot(t)
	mod := t.TempDir()
	if err := os.WriteFile(filepath.Join(mod, "go.mod"), []byte(fmt.Sprintf(`module cvtestplugin

go 1.26.0

require (
	github.com/dlebee/credential-vault v0.0.0
	github.com/extism/go-pdk v1.1.3
)

replace github.com/dlebee/credential-vault => %s
`, repo)), 0o600); err != nil {
		t.Fatal(err)
	}
	return writeWasmDist(t, mod, id, path, exports, daemons, src)
}

func writeWasmDist(t *testing.T, mod, id, path string, exports []string, daemons map[string][]string, src string) string {
	t.Helper()
	wasmDir := filepath.Join(mod, "wasm")
	if err := os.Mkdir(wasmDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wasmDir, "main.go"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir = mod
	if b, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, b)
	}
	dist := filepath.Join(mod, "dist")
	if err := os.Mkdir(dist, 0o700); err != nil {
		t.Fatal(err)
	}
	build := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-buildmode=c-shared", "-o", filepath.Join(dist, "plugin.wasm"), ".")
	build.Dir = wasmDir
	build.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build wasm: %v\n%s", err, b)
	}
	wasmBytes, err := os.ReadFile(filepath.Join(dist, "plugin.wasm"))
	if err != nil {
		t.Fatal(err)
	}
	var man strings.Builder
	fmt.Fprintf(&man, "manifest: 1\nid: %s\nname: Test\nversion: \"0.1.0\"\nprotocol: cv.plugin.v1\nauthor: test\nrepository: github.com/dlebee/credential-vault\npath: %s\n", id, path)
	if len(daemons) > 0 {
		man.WriteString("daemons:\n")
		for name, chans := range daemons {
			fmt.Fprintf(&man, "  %s:\n", name)
			if len(chans) > 0 {
				man.WriteString("    channels:\n")
				for _, ch := range chans {
					fmt.Fprintf(&man, "      %s:\n        type: unix\n", ch)
				}
			} else {
				man.WriteString("    {}\n")
			}
		}
	}
	if len(exports) > 0 {
		man.WriteString("exports:\n")
		for _, exp := range exports {
			fmt.Fprintf(&man, "  - %q\n", exp)
		}
	}
	man.WriteString("assets:\n")
	fmt.Fprintf(&man, "  plugin.wasm: \"sha256:%s\"\n", hexSHA(wasmBytes))
	var sums strings.Builder
	files := map[string][]byte{"plugin.wasm": wasmBytes}
	for name := range daemons {
		for _, arch := range []string{"arm64", "amd64"} {
			asset := name + "-linux-" + arch
			blob := []byte("daemon-" + asset)
			if err := os.WriteFile(filepath.Join(dist, asset), blob, 0o600); err != nil {
				t.Fatal(err)
			}
			files[asset] = blob
			fmt.Fprintf(&man, "  %s: \"sha256:%s\"\n", asset, hexSHA(blob))
		}
	}
	manBytes := []byte(man.String())
	if err := os.WriteFile(filepath.Join(dist, "cvplugin.yaml"), manBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	files["cvplugin.yaml"] = manBytes
	for _, name := range sortedKeys(files) {
		fmt.Fprintf(&sums, "%s  %s\n", hexSHA(files[name]), name)
	}
	if err := os.WriteFile(filepath.Join(dist, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dist
}

func wasmSource(exportName, body, daemonName, daemonMethod string) string {
	return fmt.Sprintf(`//go:build wasip1

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"sync/atomic"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	exportName = %q
	exportBody = %q
	daemonName = %q
	daemonMethod = %q
)

var nextID atomic.Int64

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

//go:wasmexport start
func start() int32 {
	if exportName != "" {
		if err := writeExport(); err != nil {
			pdk.SetVar("status", []byte(err.Error()))
		} else {
			pdk.SetVar("status", []byte("exported"))
		}
	}
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	_ = pdk.InputJSON(&ev)
	if ev.Kind == protocol.UIClick && daemonName != "" {
		if err := callDaemon(); err != nil {
			pdk.SetVar("status", []byte(err.Error()))
		} else {
			pdk.SetVar("status", []byte("called"))
		}
	}
	status := string(pdk.GetVar("status"))
	if status == "" {
		status = "ready"
	}
	tree := map[string]any{
		"stack": []any{
			map[string]any{"status": map[string]any{"level": "ready", "text": status}},
		},
	}
	_ = pdk.OutputJSON(tree)
	return 0
}

//go:wasmexport merge
func merge() int32 {
	_ = pdk.OutputJSON(map[string]string{"contentBase64": base64.StdEncoding.EncodeToString([]byte(exportBody))})
	return 0
}

func writeExport() error {
	id := nextID.Add(1)
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodExport, protocol.ExportParams{
		Name:          exportName,
		ContentBase64: base64.StdEncoding.EncodeToString([]byte(exportBody)),
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%%s", resp.Error.Message)
	}
	return nil
}

func callDaemon() error {
	id := nextID.Add(1)
	call, err := protocol.NewRequest(protocol.NumberID(id), daemonMethod, nil)
	if err != nil {
		return err
	}
	req, err := protocol.NewRequest(protocol.NumberID(id), protocol.MethodDaemon, protocol.DaemonParams{
		Daemon: daemonName,
		Call:   call,
	})
	if err != nil {
		return err
	}
	reply, err := callHost(req)
	if err != nil {
		return err
	}
	msg, err := protocol.Decode(reply)
	if err != nil {
		return err
	}
	resp, err := msg.Response()
	if err != nil {
		return err
	}
	if resp.Error != nil {
		return fmt.Errorf("%%s", resp.Error.Message)
	}
	pdk.SetVar("tokenReply", resp.Result)
	return nil
}

func callHost(msg any) (json.RawMessage, error) {
	b, err := json.Marshal(msg)
	if err != nil {
		return nil, err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return nil, nil
	}
	found := pdk.FindMemory(out)
	return json.RawMessage(found.ReadBytes()), nil
}
`, exportName, body, daemonName, daemonMethod)
}

func rewriteHelloRepo(t *testing.T, dist, repo, path string) string {
	t.Helper()
	return rewriteManifest(t, dist, func(s string) string {
		s = strings.Replace(s, "repository: github.com/dlebee/credential-vault", "repository: "+repo, 1)
		if path == "" {
			s = strings.Replace(s, "path: plugins/hello\n", "", 1)
		}
		return s
	})
}

func rewriteHelloID(t *testing.T, dist, id, repo, path string) string {
	t.Helper()
	return rewriteManifest(t, dist, func(s string) string {
		s = strings.Replace(s, "id: hello\n", "id: "+id+"\n", 1)
		s = strings.Replace(s, "repository: github.com/dlebee/credential-vault", "repository: "+repo, 1)
		s = strings.Replace(s, "path: plugins/hello\n", "", 1)
		_ = path
		return s
	})
}

func rewriteManifest(t *testing.T, dist string, edit func(string) string) string {
	t.Helper()
	dst := t.TempDir()
	ents, err := os.ReadDir(dist)
	if err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{}
	for _, e := range ents {
		if e.Name() == "SHA256SUMS" {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dist, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "cvplugin.yaml" {
			b = []byte(edit(string(b)))
		}
		files[e.Name()] = b
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var sums strings.Builder
	for _, name := range sortedKeys(files) {
		fmt.Fprintf(&sums, "%s  %s\n", hexSHA(files[name]), name)
	}
	if err := os.WriteFile(filepath.Join(dst, "SHA256SUMS"), []byte(sums.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	return dst
}

func removalWasmSource(perVault, mergeMany, mergeOne string) string {
	return fmt.Sprintf(`//go:build wasip1

package main

import (
	"encoding/base64"
	"encoding/json"
	"fmt"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

const (
	perVault = %q
	mergeMany = %q
	mergeOne = %q
)

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	_ = pdk.InputJSON(&params)
	name := params.Vault + ".gitconfig"
	_ = writeExport(name, perVault)
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	_ = pdk.OutputJSON(map[string]any{"stack": []any{map[string]any{"status": map[string]any{"level": "ready", "text": "ready"}}}})
	return 0
}

//go:wasmexport merge
func merge() int32 {
	var params protocol.MergeParams
	_ = pdk.InputJSON(&params)
	body := mergeMany
	if len(params.Files) < 2 {
		body = mergeOne
	}
	_ = pdk.OutputJSON(map[string]string{"contentBase64": base64.StdEncoding.EncodeToString([]byte(body))})
	return 0
}

func writeExport(name, body string) error {
	req, err := protocol.NewRequest(protocol.NumberID(1), protocol.MethodExport, protocol.ExportParams{
		Name:          name,
		ContentBase64: base64.StdEncoding.EncodeToString([]byte(body)),
	})
	if err != nil {
		return err
	}
	b, err := json.Marshal(req)
	if err != nil {
		return err
	}
	mem := pdk.AllocateBytes(b)
	out := cvHost(mem.Offset())
	if out == 0 {
		return fmt.Errorf("export failed")
	}
	return nil
}
`, perVault, mergeMany, mergeOne)
}

func hexSHA(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

func sortedKeys(files map[string][]byte) []string {
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	for i := 0; i < len(names); i++ {
		for j := i + 1; j < len(names); j++ {
			if names[j] < names[i] {
				names[i], names[j] = names[j], names[i]
			}
		}
	}
	return names
}
