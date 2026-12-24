//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/engine"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/protocol"
)

// az on the Mac goes through a proxy inside an open vault, and the vault's
// network rules decide what it reaches. This sends requests the way az
// does, through a real VM to real sites. No Azure account is used, so what
// a signed-in vault adds is covered by the plugin's own tests instead.
func TestHostAzThroughVault(t *testing.T) {
	cmd := exec.Command("make", "-C", filepath.Join(repoRoot(), "plugins", "azure-cli"), "dist")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make azure-cli dist: %v\n%s", err, out)
	}
	helper := filepath.Join(t.TempDir(), "cv")
	build := exec.Command("go", "build", "-o", helper, "./cmd/cv")
	build.Dir = repoRoot()
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build cv: %v\n%s", err, out)
	}
	h := NewHarness(t, func(c *engine.Config) { c.Helper = helper })
	const vault = "vaz"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "azure-cli")

	// The switch edits ~/.zshrc: never the real one.
	home := t.TempDir()
	t.Setenv("HOME", home)
	h.Approve(1)
	on := true
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	if _, err := h.Engine.PluginEvent(ctx, vault, "azure-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &on}); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(home, ".zshrc")); err != nil || !strings.Contains(string(raw), "credential-vault") {
		t.Fatalf(".zshrc: %v\n%s", err, raw)
	}

	dir := filepath.Join(h.Root, "exports", "azure-cli", "az", vault)
	read := func(name string) []byte {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil || len(raw) == 0 {
			t.Fatalf("%s: %v, %d bytes", name, err, len(raw))
		}
		return raw
	}
	proxy, err := url.Parse(strings.TrimSpace(string(read("proxy"))))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(read("ca.pem")) {
		t.Fatal("ca.pem holds no certificate")
	}
	get := func(address string) (int, string) {
		t.Helper()
		tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		resp, err := (&http.Client{Transport: tr, Timeout: time.Minute}).Get(address)
		if err != nil {
			t.Fatalf("GET %s: %v", address, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return resp.StatusCode, string(body)
	}

	// Azure's own API, allowed by the plugin's rule: Azure answers that
	// nobody is signed in, so the request reached it and got no token.
	code, body := get("https://management.azure.com/subscriptions?api-version=2022-12-01")
	if code != http.StatusUnauthorized || strings.Contains(body, "credential-vault") {
		t.Fatalf("Azure: %d\n%s", code, body)
	}
	refused := func(when string) {
		t.Helper()
		if code, body := get("https://example.com/"); code != http.StatusForbidden || !strings.Contains(body, "no network rule for example.com:443") {
			t.Fatalf("%s: %d\n%s", when, code, body)
		}
	}
	refused("without a rule")
	h.Approve(1)
	if _, err := h.Engine.AddRule(ctx, vault, rules.AddRequest{Host: "example.com", For: 10 * time.Minute, App: "Claude", Reason: "try it"}); err != nil {
		t.Fatal(err)
	}
	if code, body := get("https://example.com/"); code != http.StatusOK || !strings.Contains(body, "Example Domain") {
		t.Fatalf("with a temporary rule: %d\n%s", code, body)
	}
	if err := h.Engine.RemoveRule(vault, "example.com:443"); err != nil {
		t.Fatal(err)
	}
	refused("after the rule")

	off := false
	if _, err := h.Engine.PluginEvent(ctx, vault, "azure-cli", protocol.UIParams{Kind: protocol.UIToggle, ID: "az-on-mac", On: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(home, ".zshrc")); !os.IsNotExist(err) {
		t.Fatalf(".zshrc is still there: %v", err)
	}
	h.Lock(vault)
	h.Destroy(vault)
}
