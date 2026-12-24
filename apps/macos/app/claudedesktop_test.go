package main

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func unzip(t *testing.T, b []byte) map[string][]byte {
	t.Helper()
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		r, _ := f.Open()
		out[f.Name], _ = io.ReadAll(r)
		r.Close()
		if f.Name == "server/credential-vault-mcp" && f.Mode()&0o111 == 0 {
			t.Fatal("server script is not executable")
		}
	}
	return out
}

// The extension names this app's data folder and the Claude Desktop
// pairing's code file, holds no code, and lists every MCP tool.
func TestBuildDesktopExtension(t *testing.T) {
	b, err := BuildDesktopExtension("/Users/someone/.cv-rewrite-setup")
	if err != nil {
		t.Fatal(err)
	}
	files := unzip(t, b)
	var m struct {
		Name    string `json:"name"`
		Version string `json:"version"`
		Tools   []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	if err := json.Unmarshal(files["manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	if m.Name != "credential-vault" || m.Version != DesktopExtVersion || len(m.Tools) != 7 {
		t.Fatalf("manifest %+v", m)
	}
	script := string(files["server/credential-vault-mcp"])
	for _, want := range []string{`${CV_HOME:-/Users/someone/.cv-rewrite-setup}`, `"$home/run/helper"`, `mcp --token-file "$home/mcp/claude-desktop.token"`} {
		if !strings.Contains(script, want) {
			t.Fatalf("script lacks %s:\n%s", want, script)
		}
	}
	if strings.Contains(script, "cvp_") || len(files["icon.png"]) == 0 {
		t.Fatal("bad extension contents")
	}
	if _, err := BuildDesktopExtension("relative"); err == nil {
		t.Fatal("relative root accepted")
	}
}

// The script really starts the helper named by the pointer, with the
// pairing's code file.
func TestDesktopScriptRunsHelper(t *testing.T) {
	root, _ := os.MkdirTemp("", "cvd")
	defer os.RemoveAll(root)
	os.MkdirAll(filepath.Join(root, "run"), 0o700)
	helper := filepath.Join(root, "fake-helper")
	os.WriteFile(helper, []byte("#!/bin/sh\necho \"$@\"\n"), 0o755)
	os.WriteFile(filepath.Join(root, "run", "helper"), []byte(helper+"\n"), 0o600)
	script := filepath.Join(root, "server.sh")
	os.WriteFile(script, []byte(desktopScript(root)), 0o755)
	cmd := exec.Command(script)
	cmd.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + root}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v %s", err, out)
	}
	if got := strings.TrimSpace(string(out)); got != "mcp --token-file "+root+"/mcp/claude-desktop.token" {
		t.Fatalf("helper got %q", got)
	}
	os.Remove(filepath.Join(root, "run", "helper"))
	if out, err := exec.Command(script).CombinedOutput(); err == nil || !strings.Contains(string(out), "open the Credential Vault app") {
		t.Fatalf("without the app: %v %s", err, out)
	}
}

// Install writes the .mcpb and opens it; Installed sees only an extension
// that reads this app's data folder.
func TestClaudeDesktopInstallAndDetect(t *testing.T) {
	root := t.TempDir()
	ext := t.TempDir()
	var opened string
	cd := ClaudeDesktop{Root: root, ExtensionsDir: ext, Open: func(_ context.Context, p string) error { opened = p; return nil }}
	if cd.Installed() {
		t.Fatal("installed before install")
	}
	if err := cd.Install(context.Background()); err != nil {
		t.Fatal(err)
	}
	if opened != filepath.Join(root, "mcp", "credential-vault.mcpb") {
		t.Fatalf("opened %q", opened)
	}
	b, _ := os.ReadFile(opened)
	files := unzip(t, b)
	// Claude Desktop unpacks it.
	dir := filepath.Join(ext, "local.mcpb.someone.credential-vault")
	os.MkdirAll(filepath.Join(dir, "server"), 0o755)
	os.WriteFile(filepath.Join(dir, "manifest.json"), files["manifest.json"], 0o644)
	os.WriteFile(filepath.Join(dir, "server", "credential-vault-mcp"), files["server/credential-vault-mcp"], 0o755)
	if !cd.Installed() {
		t.Fatal("unpacked extension not seen")
	}
	other := ClaudeDesktop{Root: "/Users/someone/.cv", ExtensionsDir: ext}
	if other.Installed() {
		t.Fatal("another app's data folder matched")
	}
}
