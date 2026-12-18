package main

import (
	"archive/zip"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestMCPBForClaudeDesktop(t *testing.T) {
	s, _ := start(t)
	pr := s.do(request{Op: "mcp-pair-begin", Client: "Claude"})
	r := s.do(request{Op: "mcp-desktop", Pair: pr.Pairing.Pair.ID})
	if !r.OK || r.Line != filepath.Join(mcpDir(), "claude.mcpb") {
		t.Fatalf("%+v", r)
	}
	if st, _ := os.Stat(r.Line); st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	zr, err := zip.OpenReader(r.Line)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	files := map[string]*zip.File{}
	for _, f := range zr.File {
		files[f.Name] = f
	}
	read := func(n string) []byte {
		rc, err := files[n].Open()
		if err != nil {
			t.Fatal(n, err)
		}
		defer rc.Close()
		b, _ := io.ReadAll(rc)
		return b
	}
	var m map[string]any
	if err := json.Unmarshal(read("manifest.json"), &m); err != nil {
		t.Fatal(err)
	}
	srv := m["server"].(map[string]any)
	cfg := srv["mcp_config"].(map[string]any)
	if m["manifest_version"] != "0.3" || srv["type"] != "binary" || cfg["env"].(map[string]any)["CV_MCP_TOKEN"] != pr.Pairing.Code {
		t.Errorf("manifest %v", m)
	}
	if files["icon.png"] == nil || m["icon"] != "icon.png" || m["long_description"] == nil || len(m["tools"].([]any)) != len(mcpTools) {
		t.Errorf("icon, long_description or tools missing: %v", m)
	}
	if f := files["server/credential-vault-mcp"]; f == nil || f.Mode().Perm()&0o100 == 0 {
		t.Fatal("server script missing or not executable")
	}
	// The script runs the launcher, which reaches the engine with the code.
	dir := t.TempDir()
	script := filepath.Join(dir, "run")
	os.WriteFile(script, read("server/credential-vault-mcp"), 0o755)
	if !strings.Contains(string(read("server/credential-vault-mcp")), helperPath()) {
		t.Errorf("script doesn't run the helper")
	}
	cmd := exec.Command("/bin/sh", "-n", script)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Errorf("script syntax: %v %s", err, out)
	}

	// What Claude Desktop has installed: nothing, then our extension
	// unpacked (as Claude does), matched to its pairing by its code.
	ext := t.TempDir()
	old := claudeExtensionsDir
	claudeExtensionsDir = func() string { return ext }
	defer func() { claudeExtensionsDir = old }()
	if d := s.do(request{Op: "mcp-pairs"}).Desktop; d == nil || d.Installed || d.Current != appVersion() {
		t.Fatalf("before install: %+v", d)
	}
	os.MkdirAll(filepath.Join(ext, "local.credential-vault"), 0o700)
	os.WriteFile(filepath.Join(ext, "local.credential-vault", "manifest.json"), read("manifest.json"), 0o600)
	os.MkdirAll(filepath.Join(ext, "other"), 0o700)
	os.WriteFile(filepath.Join(ext, "other", "manifest.json"), []byte(`{"name":"blender","version":"9"}`), 0o600)
	d := s.do(request{Op: "mcp-pairs"}).Desktop
	if d == nil || !d.Installed || d.Version != appVersion() || d.Pair != pr.Pairing.Pair.ID {
		t.Fatalf("installed: %+v", d)
	}
	if raw, _ := json.Marshal(d); strings.Contains(string(raw), pr.Pairing.Code) {
		t.Error("the code leaks through mcp-pairs")
	}
}
