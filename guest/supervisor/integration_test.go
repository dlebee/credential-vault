package supervisor

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io/fs"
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

// A relayed call can carry a credential: a provider's answer to
// cv/kubernetes/v1/kube-credential or cv/git/v1/git-credential is a token.
// The supervisor passes the params and the result on and records neither:
// the note for the audit log says who called whom, which call, and whether
// it worked; no subscriber of either plugin sees the relayed lines; and
// nothing of them is in a daemon's captured output or in a file.
func TestRelayRecordsNoContent(t *testing.T) {
	const inParams, inResult = "marker-in-the-params-5d1c9e", "marker-in-the-result-b7a40f"
	for _, hooked := range []bool{false, true} {
		dir := t.TempDir()
		sup := newTestSup(t, dir, Config{})
		kubeEnv := filepath.Join(dir, "kube-env")
		ready := filepath.Join(dir, "ready")
		kube := Daemon{
			Plugin: "kubernetes", Name: "kubed", Path: os.Args[0],
			Args:        []string{"--cv-daemon", "--id=kubed", "--env-file=" + kubeEnv},
			Integration: &Integration{Namespace: "cv/kubernetes", Title: "Kubernetes", Accepts: []string{"v1/kube-credential"}},
		}
		az := Daemon{
			Plugin: "azure-cli", Name: "cli", Path: os.Args[0],
			Args: []string{"--cv-daemon", "--id=az", "--token=" + inResult, "--ready=" + ready},
			Integration: &Integration{
				Namespace: "cv/azure-cli", Title: "Azure CLI",
				Provides: map[string]Provided{"kubernetes": {Name: "cv/kubernetes", Calls: []string{"v1/kube-credential"}}},
			},
		}
		if err := sup.Start(context.Background(), []Daemon{kube, az}); err != nil {
			t.Fatal(err)
		}
		waitReady(t, ready)
		// Everything the supervisor hands on about the call is collected.
		var said bytes.Buffer
		hookNotes := make(chan []byte, 8)
		if hooked {
			sup.SetIntegrationHook(func(plugin, daemon string, note []byte) { hookNotes <- append([]byte(plugin+" "+daemon+" "), note...) })
		}
		var subs []<-chan ControlMessage
		for _, plugin := range []string{"kubernetes", "azure-cli"} {
			ch, cancel, err := sup.Subscribe(plugin)
			if err != nil {
				t.Fatal(err)
			}
			defer cancel()
			subs = append(subs, ch)
		}

		c, err := net.Dial("unix", envOf(t, kubeEnv)["CV_INTEGRATION_SOCKET"])
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(10 * time.Second))
		req, _ := json.Marshal(map[string]any{"id": 1, "to": "azure-cli", "call": "v1/kube-credential",
			"params": map[string]any{"server": "https://x.example", "exec": map[string]any{"command": "kubelogin", "args": []string{inParams}}}})
		if _, err := c.Write(append(req, '\n')); err != nil {
			t.Fatal(err)
		}
		line, err := bufio.NewReader(c).ReadBytes('\n')
		c.Close()
		// The caller, and only the caller, gets the answer.
		if err != nil || !bytes.Contains(line, []byte(`"token":"`+inResult+`"`)) {
			t.Fatalf("the relayed answer: %s %v", line, err)
		}

		var note []byte
		wait := time.After(5 * time.Second)
		for note == nil {
			select {
			case n := <-hookNotes:
				note = n
			case m := <-subs[0]:
				said.Write(m.Msg)
				if bytes.Contains(m.Msg, []byte(MethodIntegrationCalled)) {
					note = m.Msg
				}
			case m := <-subs[1]:
				said.Write(m.Msg)
			case <-wait:
				t.Fatal("no note about the relayed call")
			}
		}
		said.Write(note)
		at := bytes.IndexByte(note, '{')
		var parsed struct {
			Method string         `json:"method"`
			Params map[string]any `json:"params"`
		}
		if err := json.Unmarshal(note[at:], &parsed); err != nil {
			t.Fatal(err)
		}
		if parsed.Method != MethodIntegrationCalled || len(parsed.Params) != 3 || parsed.Params["to"] != "azure-cli" ||
			parsed.Params["call"] != "cv/kubernetes/v1/kube-credential" || parsed.Params["ok"] != true {
			t.Fatalf("the note holds more than who, which call and whether it worked: %s", note)
		}
		// Anything else a subscriber gets shortly after.
		quiet := time.After(300 * time.Millisecond)
	drain:
		for {
			select {
			case m := <-subs[0]:
				said.Write(m.Msg)
			case m := <-subs[1]:
				said.Write(m.Msg)
			case n := <-hookNotes:
				said.Write(n)
			case <-quiet:
				break drain
			}
		}
		for _, d := range []Daemon{kube, az} {
			logs, err := sup.Logs(d.Plugin, d.Name)
			if err != nil {
				t.Fatal(err)
			}
			for _, l := range logs {
				said.WriteString(l.Text + "\n")
			}
		}
		status, _ := json.Marshal(sup.Status())
		said.Write(status)
		_ = filepath.WalkDir(dir, func(path string, e fs.DirEntry, err error) error {
			if err == nil && e.Type().IsRegular() {
				body, _ := os.ReadFile(path)
				said.WriteString(path + "\n")
				said.Write(body)
			}
			return nil
		})
		for _, marker := range []string{inParams, inResult} {
			if bytes.Contains(said.Bytes(), []byte(marker)) {
				t.Fatalf("hook %t: %s was recorded or handed on:\n%s", hooked, marker, said.Bytes())
			}
		}
	}
}
