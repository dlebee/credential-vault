//go:build fakes

package engine_test

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/installer"
)

// withMinApp copies the hello release and sets minApp in its manifest,
// with SHA256SUMS rewritten to match.
func withMinApp(t *testing.T, dist, minApp string) string {
	t.Helper()
	dir := copyDir(t, dist)
	mp := filepath.Join(dir, "cvplugin.yaml")
	raw, err := os.ReadFile(mp)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(raw), "protocol:", fmt.Sprintf("minApp: %q\nprotocol:", minApp), 1)
	if err := os.WriteFile(mp, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	sp := filepath.Join(dir, "SHA256SUMS")
	sums, err := os.ReadFile(sp)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	var out []string
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		if strings.HasSuffix(line, "  cvplugin.yaml") {
			line = hex.EncodeToString(sum[:]) + "  cvplugin.yaml"
		}
		out = append(out, line)
	}
	if err := os.WriteFile(sp, []byte(strings.Join(out, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestPlanRefusesNewerMinApp(t *testing.T) {
	h := newHarness(t, func(c *engine.Config) { c.AppVersion = "0.8.0" })
	h.createAndUnlock()
	dir := withMinApp(t, h.dist, "0.9.0")
	err := h.installHello(dir)
	if !errors.Is(err, installer.ErrAppTooOld) {
		t.Fatalf("install = %v, want ErrAppTooOld", err)
	}
	want := "needs Credential Vault 0.9.0 or newer; this is 0.8.0. Update Credential Vault first."
	if !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err.Error(), want)
	}
	recs, err := h.eng.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 0 {
		t.Fatalf("installed = %+v", recs)
	}

	// The same release installs on an app that is new enough.
	ok := newHarness(t, func(c *engine.Config) { c.AppVersion = "0.9.0" })
	ok.createAndUnlock()
	if err := ok.installHello(withMinApp(t, ok.dist, "0.9.0")); err != nil {
		t.Fatal(err)
	}
}

func TestDevBuildSkipsMinApp(t *testing.T) {
	h := newHarness(t, func(c *engine.Config) { c.AppVersion = "dev" })
	h.createAndUnlock()
	if err := h.installHello(withMinApp(t, h.dist, "99.0.0")); err != nil {
		t.Fatal(err)
	}
}
