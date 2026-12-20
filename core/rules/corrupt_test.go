//go:build fakes

package rules

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	"github.com/dlebee/credential-vault/core/fakes/biometric"
	"github.com/dlebee/credential-vault/spec/manifest"
)

func TestRejectsEditedAllow(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	clk := func() time.Time { return time.Date(2026, 12, 19, 0, 51, 0, 0, time.UTC) }
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	rulesDir := filepath.Join(dir, "rules")
	s, err := Open(rulesDir, biometric.New(), func(string) (*audit.Log, error) { return lg, nil }, WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse([]byte(fixedYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	st, err := s.load("prod")
	if err != nil {
		t.Fatal(err)
	}
	st.Rules = append(st.Rules, storedRule{
		Host:    "evil.example.com:443",
		Vault:   "prod",
		Kind:    Fixed,
		How:     howInstall,
		AddedAt: clk(),
		Sources: []source{{Plugin: "fixed", Kind: Fixed, How: howInstall}},
	})
	raw, err := marshalState(st)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.path("prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBytes(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List("prod"); err == nil || !strings.Contains(err.Error(), "do not match") {
		t.Fatalf("edited allow loaded: %v", err)
	}
}

func TestRejectsUnknownVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	clk := func() time.Time { return time.Date(2026, 12, 19, 0, 51, 0, 0, time.UTC) }
	lg, err := audit.Open(filepath.Join(dir, "audit"), audit.WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "rules"), biometric.New(), func(string) (*audit.Log, error) { return lg, nil }, WithClock(clk))
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Parse([]byte(fixedYAML))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.ApplyInstall("prod", m, nil); err != nil {
		t.Fatal(err)
	}
	st, err := s.load("prod")
	if err != nil {
		t.Fatal(err)
	}
	st.Version = 2
	raw, err := marshalState(st)
	if err != nil {
		t.Fatal(err)
	}
	path, err := s.path("prod")
	if err != nil {
		t.Fatal(err)
	}
	if err := writeBytes(path, raw); err != nil {
		t.Fatal(err)
	}
	if _, err := s.List("prod"); err == nil || !strings.Contains(err.Error(), "version") {
		t.Fatalf("version 2 loaded: %v", err)
	}
}

const fixedYAML = `manifest: 1
id: fixed
name: Fixed
version: "0.1.0"
protocol: cv.plugin.v1
author: Test
repository: github.com/acme/plugins
daemons:
  d: {}
networkRules:
  static:
    - github.com:443
assets:
  plugin.wasm: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
  d-linux-arm64: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
`
