package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/src/core/vault"
)

func unzip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		out[f.Name], _ = io.ReadAll(rc)
		rc.Close()
		if f.Name == "server/credential-vault-mcp" && f.Mode().Perm()&0o100 == 0 {
			t.Error("script not executable")
		}
	}
	return out
}

func TestStaticMCPB(t *testing.T) {
	a, _ := buildStaticMCPB("1.2.3")
	b, _ := buildStaticMCPB("1.2.3")
	if !bytes.Equal(a, b) {
		t.Error("two builds differ: a release couldn't be reproduced")
	}
	files := unzip(t, a)
	var m map[string]any
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	if m["version"] != "1.2.3" || m["icon"] != "icon.png" || files["icon.png"] == nil || len(m["tools"].([]any)) != len(mcpTools) {
		t.Errorf("manifest %v", m)
	}
	if strings.Contains(string(a), "cvp_") || strings.Contains(string(files["manifest.json"]), "CV_MCP_TOKEN") {
		t.Error("the extension holds a code")
	}
	if !strings.Contains(string(files["server/credential-vault-mcp"]), "mcp/claude-desktop.token") {
		t.Error("script doesn't use the Claude Desktop pairing")
	}
}

func TestDesktopExtensionInstall(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "credential-vault")
	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	s, _, _ := mcpSetup(t)
	// No release pinned: the app builds the extension itself (no network).
	oldPin := desktopPinJSON
	desktopPinJSON = []byte(`{}`)
	defer func() { desktopPinJSON = oldPin }()
	// The engine says where it is; point it at the built launcher instead of
	// the test binary.
	os.WriteFile(filepath.Join(vault.Home(), "run", "helper"), []byte(bin+"\n"), 0o600)

	r := s.do(request{Op: "mcp-desktop"})
	if !r.OK || r.Line != filepath.Join(mcpDir(), "credential-vault-local.mcpb") {
		t.Fatalf("%+v", r)
	}
	var id string
	for _, p := range s.do(request{Op: "mcp-pairs"}).Pairs {
		if p.Name == desktopPairName {
			id = p.ID
		}
	}
	if id == "" {
		t.Fatal("no Claude Desktop pairing")
	}
	// Again: the same pairing, not a second one.
	s.do(request{Op: "mcp-desktop"})
	n := 0
	for _, p := range s.do(request{Op: "mcp-pairs"}).Pairs {
		if p.Name == desktopPairName {
			n++
		}
	}
	if n != 1 {
		t.Errorf("%d Claude Desktop pairings", n)
	}

	// Run the extension's script the way Claude does: it reaches the engine
	// as Claude Desktop.
	b, _ := os.ReadFile(r.Line)
	script := filepath.Join(t.TempDir(), "run")
	os.WriteFile(script, unzip(t, b)["server/credential-vault-mcp"], 0o755)
	cmd := exec.Command(script)
	cmd.Env = append(os.Environ(), "CV_HOME="+vault.Home())
	cmd.Stdin = strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}` + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"whoami","arguments":{}}}` + "\n")
	out, err := cmd.Output()
	if err != nil || !strings.Contains(string(out), `Claude Desktop`) {
		t.Fatalf("script: %v %s", err, out)
	}

	// Installed in Claude: matched to the pairing by name.
	ext := t.TempDir()
	old := claudeExtensionsDir
	claudeExtensionsDir = func() string { return ext }
	defer func() { claudeExtensionsDir = old }()
	os.MkdirAll(filepath.Join(ext, "local.mcpb.x"), 0o700)
	os.WriteFile(filepath.Join(ext, "local.mcpb.x", "manifest.json"), unzip(t, b)["manifest.json"], 0o600)
	if d := s.do(request{Op: "mcp-pairs"}).Desktop; d == nil || !d.Installed || d.Pair != id || d.Version != desktopVersion() {
		t.Errorf("installed: %+v", d)
	}
}

func TestDesktopExtensionPinnedDownload(t *testing.T) {
	good, _ := buildStaticMCPB("9.9.9")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write(good) }))
	defer srv.Close()
	s, _, _ := mcpSetup(t)
	old := desktopPinJSON
	defer func() { desktopPinJSON = old }()
	pin := func(sum string) {
		desktopPinJSON, _ = json.Marshal(desktopPin{Version: "9.9.9", URL: srv.URL + "/credential-vault.mcpb", SHA256: sum, Size: int64(len(good))})
	}
	pin(fmt.Sprintf("%x", sha256.Sum256(good)))
	r := s.do(request{Op: "mcp-desktop"})
	if !r.OK || r.Line != filepath.Join(mcpDir(), "credential-vault-9.9.9.mcpb") {
		t.Fatalf("%+v", r)
	}
	if b, _ := os.ReadFile(r.Line); !bytes.Equal(b, good) {
		t.Error("downloaded file differs")
	}
	os.Remove(r.Line)
	pin(strings.Repeat("0", 64))
	if r := s.do(request{Op: "mcp-desktop"}); r.OK || !strings.Contains(r.Error, "checksum mismatch") {
		t.Errorf("bad checksum accepted: %+v", r)
	}
}
