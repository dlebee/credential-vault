package supervisor

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func envOf(t *testing.T, path string) map[string]string {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		if k, v, ok := strings.Cut(line, "="); ok {
			got[k] = v
		}
	}
	return got
}

func TestIntegrationRelay(t *testing.T) {
	dir := t.TempDir()
	sup := newTestSup(t, dir, Config{})
	ready := filepath.Join(dir, "ready")
	kubeEnv := filepath.Join(dir, "kube-env")
	azEnv := filepath.Join(dir, "az-env")
	kube := Daemon{
		Plugin: "kubernetes", Name: "kubed", Path: os.Args[0],
		Args: []string{"--cv-daemon", "--id=kubed", "--env-file=" + kubeEnv},
		Integration: &Integration{
			Namespace: "cv/kubernetes", Title: "Kubernetes",
			Accepts: []string{"v1/cluster-list", "v1/kubeconfig"},
		},
	}
	az := Daemon{
		Plugin: "azure-cli", Name: "cli", Path: os.Args[0],
		Args: []string{"--cv-daemon", "--id=az", "--env-file=" + azEnv},
		Integration: &Integration{
			Namespace: "cv/azure-cli", Title: "Azure CLI",
			Provides: map[string]Provided{"kubernetes": {Name: "cv/kubernetes", Calls: []string{"v1/cluster-list", "v1/kubeconfig"}}},
		},
	}
	// Claims to provide for Kubernetes under the wrong namespace: never used.
	rogue := Daemon{
		Plugin: "rogue", Name: "r", Path: os.Args[0],
		Args: []string{"--cv-daemon", "--id=rogue", "--ready=" + ready},
		Integration: &Integration{
			Namespace: "evil/rogue", Title: "Rogue",
			Provides: map[string]Provided{"kubernetes": {Name: "evil/kubernetes", Calls: []string{"v1/cluster-list"}}},
		},
	}
	if err := sup.Start(context.Background(), []Daemon{kube, az, rogue}); err != nil {
		t.Fatal(err)
	}
	waitReady(t, ready)
	if p := envOf(t, azEnv)["CV_INTEGRATION_SOCKET"]; p != "" {
		t.Fatal("a provider-only daemon got an integration socket")
	}
	sock := envOf(t, kubeEnv)["CV_INTEGRATION_SOCKET"]
	if sock == "" {
		t.Fatal("no CV_INTEGRATION_SOCKET for the accepting daemon")
	}
	notes, cancel, err := sup.Subscribe("kubernetes")
	if err != nil {
		t.Fatal(err)
	}
	defer cancel()
	c, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	br := bufio.NewReader(c)
	ask := func(req map[string]any) map[string]any {
		t.Helper()
		raw, _ := json.Marshal(req)
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err := c.Write(append(raw, '\n')); err != nil {
			t.Fatal(err)
		}
		line, err := br.ReadBytes('\n')
		if err != nil {
			t.Fatal(err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	got := ask(map[string]any{"id": 1, "call": "providers", "for": "v1/cluster-list"})
	provs, _ := got["result"].(map[string]any)["providers"].([]any)
	if len(provs) != 1 || provs[0].(map[string]any)["plugin"] != "azure-cli" || provs[0].(map[string]any)["title"] != "Azure CLI" {
		t.Fatalf("providers %v", got)
	}

	got = ask(map[string]any{"id": 2, "to": "azure-cli", "call": "v1/cluster-list", "params": map[string]any{}})
	res, _ := got["result"].(map[string]any)
	if res == nil || res["daemon"] != "az" || res["method"] != "cv/kubernetes/v1/cluster-list" {
		t.Fatalf("relayed call %v", got)
	}
	select {
	case m := <-notes:
		if !strings.Contains(string(m.Msg), `"integration.called"`) || !strings.Contains(string(m.Msg), `"to":"azure-cli"`) {
			t.Fatalf("audit note %s", m.Msg)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no integration.called note for the audit log")
	}

	refused := []map[string]any{
		{"id": 3, "to": "rogue", "call": "v1/cluster-list"},
		{"id": 4, "to": "azure-cli", "call": "v1/cluster-delete"},
		{"id": 5, "to": "kubernetes", "call": "v1/cluster-list"},
		{"id": 6, "to": "nobody", "call": "v1/cluster-list"},
		{"id": 7, "call": "providers", "for": "v1/other"},
	}
	for _, req := range refused {
		if got := ask(req); got["error"] == nil {
			t.Fatalf("%v was relayed: %v", req, got)
		}
	}

	if err := sup.StopPlugin("azure-cli"); err != nil {
		t.Fatal(err)
	}
	if got := ask(map[string]any{"id": 8, "to": "azure-cli", "call": "v1/cluster-list"}); got["error"] == nil {
		t.Fatalf("call to a stopped provider %v", got)
	}
	got = ask(map[string]any{"id": 9, "call": "providers", "for": "v1/cluster-list"})
	if provs, _ := got["result"].(map[string]any)["providers"].([]any); len(provs) != 0 {
		t.Fatalf("stopped provider still listed %v", got)
	}
}
