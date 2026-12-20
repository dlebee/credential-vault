//go:build fakes

package itest

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/bridge"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	promptfake "github.com/dlebee/credential-vault/core/fakes/prompt"
	"github.com/dlebee/credential-vault/core/installer"
)

func pluginInstalled(t *testing.T, h *Harness, id string) bool {
	t.Helper()
	recs, err := h.Engine.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	for _, rec := range recs {
		if rec.ID == id {
			return true
		}
	}
	return false
}

func findNamed(t *testing.T, root, name string) string {
	t.Helper()
	var found string
	_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info == nil || info.IsDir() {
			return nil
		}
		if info.Name() == name {
			found = path
		}
		return nil
	})
	return found
}

func aksKubeconfigForImport(h *Harness) string {
	ca := h.muxCA.pem
	return fmt.Sprintf(`apiVersion: v1
kind: Config
clusters:
- name: aks-prod
  cluster:
    certificate-authority-data: %s
    server: https://%s
contexts:
- name: aks-prod
  context:
    cluster: aks-prod
    user: aks-prod
current-context: aks-prod
users:
- name: aks-prod
  user:
    token: %s
`, base64.StdEncoding.EncodeToString(ca), inetfake.AKSHost, inetfake.DefaultAKSToken)
}

func b64Encode(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != want {
		t.Fatalf("%s mode %o, want %o", path, st.Mode().Perm(), want)
	}
}

func nilChoices() installer.Choices { return installer.Choices{} }

func inetServiceGitHub() string { return inetfake.ServiceGitHub }

func promptfakeAnswer(code []byte) promptfake.Answer {
	return promptfake.Answer{Value: append([]byte(nil), code...)}
}

type mcpClient struct {
	t  *testing.T
	in io.WriteCloser
	br *bufio.Reader
	id int
}

func (c *mcpClient) rpc(method string, params any) map[string]any {
	c.t.Helper()
	c.id++
	msg := map[string]any{"jsonrpc": "2.0", "id": c.id, "method": method}
	if params != nil {
		msg["params"] = params
	}
	b, err := json.Marshal(msg)
	if err != nil {
		c.t.Fatal(err)
	}
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("%s write: %v", method, err)
	}
	line, err := c.br.ReadBytes('\n')
	if err != nil {
		c.t.Fatalf("%s read: %v", method, err)
	}
	var out map[string]any
	if err := json.Unmarshal(line, &out); err != nil {
		c.t.Fatalf("%s decode %s: %v", method, line, err)
	}
	return out
}

func (c *mcpClient) notify(method string) {
	c.t.Helper()
	b, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "method": method})
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatal(err)
	}
}

func (c *mcpClient) call(tool string, args map[string]any) (string, bool, map[string]any) {
	c.t.Helper()
	if args == nil {
		args = map[string]any{}
	}
	out := c.rpc("tools/call", map[string]any{"name": tool, "arguments": args})
	if out["error"] != nil {
		return fmt.Sprint(out["error"]), true, out
	}
	res, _ := out["result"].(map[string]any)
	if res == nil {
		c.t.Fatalf("%s: no result: %v", tool, out)
	}
	content, _ := res["content"].([]any)
	if len(content) == 0 {
		return fmt.Sprint(res), res["isError"] == true, res
	}
	text, _ := content[0].(map[string]any)["text"].(string)
	return text, res["isError"] == true, res
}

func toolNames(listed map[string]any) []string {
	res, _ := listed["result"].(map[string]any)
	tools, _ := res["tools"].([]any)
	var names []string
	for _, raw := range tools {
		m, _ := raw.(map[string]any)
		name, _ := m["name"].(string)
		names = append(names, name)
	}
	return names
}

func sameNameSet(got, want []string) bool {
	if len(got) != len(want) {
		return false
	}
	have := map[string]bool{}
	for _, n := range got {
		have[n] = true
	}
	for _, n := range want {
		if !have[n] {
			return false
		}
	}
	return true
}

func bridgeCall(t *testing.T, mem *bridge.Memory, id, cmd, args string) map[string]any {
	t.Helper()
	if args == "" {
		args = "{}"
	}
	mem.Inject([]byte(`{"id":"` + id + `","cmd":"` + cmd + `","args":` + args + `}`))
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) {
		for _, raw := range mem.Sent() {
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				t.Fatal(err)
			}
			if msg["id"] == id {
				return msg
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("no reply for %s %s", id, cmd)
	return nil
}
