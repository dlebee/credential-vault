//go:build fakes

package engine_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/vaults"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// sharedKubeSource is a Kubernetes plugin that, like the released ones,
// exports its vault's file at start, marks it locked in stop and has a merge
// for the shared file. Its merge sends prod's context to dev's port, and a
// click exports a file of its own vault with the port that is clicked.
const sharedKubeSource = `//go:build wasip1

package main

import (
	"encoding/base64"
	"encoding/json"
	"strings"

	pdk "github.com/extism/go-pdk"

	"github.com/dlebee/credential-vault/spec/protocol"
)

//go:wasmimport extism:host/user cv
func cvHost(offset uint64) uint64

func main() {}

func file(vault, addr string) string {
	id := vault + "/aks"
	return "apiVersion: v1\nkind: Config\nclusters:\n- name: " + id + "\n  cluster:\n    server: \"http://" + addr + "/aks\"\n" +
		"contexts:\n- name: " + id + "\n  context:\n    cluster: " + id + "\n    user: " + id + "\nusers:\n- name: " + id + "\n  user:\n" +
		"current-context: " + id + "\n"
}

func export(state, addr string) {
	vault := string(pdk.GetVar("vault"))
	req, _ := protocol.NewRequest(protocol.NumberID(1), protocol.MethodExport, protocol.ExportParams{
		Name:          "kube/" + vault + ".config",
		ContentBase64: base64.StdEncoding.EncodeToString([]byte("# cv-shared: " + state + "\n" + file(vault, addr))),
	})
	b, _ := json.Marshal(req)
	mem := pdk.AllocateBytes(b)
	cvHost(mem.Offset())
}

//go:wasmexport start
func start() int32 {
	var params protocol.StartParams
	_ = pdk.InputJSON(&params)
	pdk.SetVar("vault", []byte(params.Vault))
	pdk.SetVar("addr", []byte(params.Channels["api"].Address))
	export("open", params.Channels["api"].Address)
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport stop
func stop() int32 {
	export("locked", string(pdk.GetVar("addr")))
	_ = pdk.OutputJSON(map[string]any{})
	return 0
}

//go:wasmexport ui
func ui() int32 {
	var ev protocol.UIParams
	_ = pdk.InputJSON(&ev)
	if ev.Kind == protocol.UIClick {
		export("open", "127.0.0.1:"+strings.TrimPrefix(ev.ID, "port-"))
	}
	_ = pdk.OutputJSON(map[string]any{
		"stack": []any{map[string]any{"status": map[string]any{"level": "ready", "text": "ready"}}},
	})
	return 0
}

//go:wasmexport merge
func merge() int32 {
	_ = pdk.OutputJSON(map[string]string{
		"contentBase64": base64.StdEncoding.EncodeToString([]byte(file("prod", string(pdk.GetVar("addr"))))),
	})
	return 0
}
`

// The shared kubeconfig is the app's own. A Kubernetes plugin that still
// has a merge works as before, and what its merge returns is not used: the
// plugin of one vault cannot send another vault's context to its own port.
func TestSharedKubeconfigIsTheApps(t *testing.T) {
	h := newHarness(t, func(cfg *engine.Config) {
		cfg.DaemonFile = func(string, string, string) (string, error) { return hellodBin, nil }
	})
	ctx := context.Background()
	h.setup()
	dist := buildWasmPluginSrc(t, "kubernetes", "plugins/kubernetes", []string{"kube/config", "kube/{{vault}}.config"},
		map[string][]string{"hellod": {"api"}}, sharedKubeSource)
	dist = rewriteManifest(t, dist, func(s string) string { return strings.Replace(s, "type: unix", "type: tcp", 1) })
	kube := filepath.Join(h.root, "exports", "kubernetes", "kube")
	port := func(vault string) string {
		raw, err := os.ReadFile(filepath.Join(h.root, "channels", vault, "kubernetes", "api", "port"))
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(raw))
	}
	entry := func(vault string) string {
		return "- name: " + vault + "/aks\n  cluster:\n    server: \"http://127.0.0.1:" + port(vault) + "/aks\"\n"
	}
	check := func(when string, has ...string) {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(kube, "config"))
		if err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		if n := strings.Count(string(raw), "server:"); n != len(has) {
			t.Errorf("%s: %d clusters\n%s", when, n, raw)
		}
		for _, v := range has {
			if !strings.Contains(string(raw), entry(v)) {
				t.Errorf("%s: %s is not at its own port\n%s", when, v, raw)
			}
		}
		if len(has) > 0 && !strings.Contains(string(raw), "current-context: "+has[0]+"/aks\n") {
			t.Errorf("%s: the current context is not %s's\n%s", when, has[0], raw)
		}
	}
	for _, vault := range []string{"prod", "dev"} {
		h.approve(1)
		if _, err := h.eng.CreateVault(ctx, vault, vaults.Options{UnlockFor: 15 * time.Minute}); err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Unlock(ctx, vault, "unlock "+vault, 0); err != nil {
			t.Fatal(err)
		}
		plan, err := h.eng.Plan(ctx, installer.Source{
			Repo:   releases.Repo{Owner: "dlebee", Name: "credential-vault", Path: "plugins/kubernetes"},
			Folder: &releases.LocalFolder{Dir: dist},
		}, vault, nil)
		if err != nil {
			t.Fatal(err)
		}
		h.approve(1)
		if err := h.eng.Install(ctx, plan, installer.Choices{}, ""); err != nil {
			t.Fatal(err)
		}
	}
	check("both open", "dev", "prod")

	// dev's own file with prod's port is refused, and the last good one stays.
	before, _ := os.ReadFile(filepath.Join(kube, "dev.config"))
	if _, err := h.eng.PluginEvent(ctx, "dev", "kubernetes", protocol.UIParams{Kind: protocol.UIClick, ID: "port-" + port("prod")}); err != nil {
		t.Fatal(err)
	}
	if after, _ := os.ReadFile(filepath.Join(kube, "dev.config")); string(after) != string(before) || !auditHas(t, h, "dev", "export.refuse") {
		t.Errorf("dev exported a file with prod's port:\n%s", after)
	}
	check("after a refused export", "dev", "prod")

	if err := h.eng.Lock("dev"); err != nil {
		t.Fatal(err)
	}
	check("dev locked", "prod")
	h.approve(1)
	if err := h.eng.Unlock(ctx, "dev", "unlock dev", 0); err != nil {
		t.Fatal(err)
	}
	check("dev open again", "dev", "prod")

	// Removing the plugin from one vault rebuilds the file for the others.
	h.approve(1)
	if err := h.eng.Remove(ctx, "prod", "kubernetes", ""); err != nil {
		t.Fatal(err)
	}
	check("removed from prod", "dev")
}
