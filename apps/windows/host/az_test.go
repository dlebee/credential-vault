//go:build windows && vmtest && fakes

package host_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAz turns on "Use this sign-in for az" and goes through the vault the way
// az does, to real sites, with a rule of one's own for one of them. Nobody
// signs in to Azure here; what a signed-in vault adds is the plugin's tests'.
func TestAz(t *testing.T) {
	if installed {
		t.Skip("changes the system PATH")
	}
	w := newWorld(t, "azure-cli")
	helper := filepath.Join(w.data, "cv.exe")
	bin := filepath.Join(t.TempDir(), "az.exe")
	for _, to := range []string{helper, bin} {
		if out, err := exec.Command("go", "build", "-o", to, "../../../cmd/cv").CombinedOutput(); err != nil {
			t.Fatalf("%v\n%s", err, out)
		}
	}
	added := 0
	w.azPath = func(context.Context) error { added++; return nil }
	p := w.open()
	w.setUp(p)
	const v = "cloud"
	p.do("vault.create", map[string]any{"name": v, "unlockFor": "1h", "memoryMB": 1024, "cpus": 2})
	p.unlock(v)
	p.install(v, "azure-cli")
	toggle := func(on bool) {
		t.Helper()
		p.do("plugin.event", map[string]any{"vault": v, "plugin": "azure-cli", "event": map[string]any{"kind": "toggle", "id": "az-on-mac", "on": on}})
	}
	toggle(true)
	if added != 1 {
		t.Fatalf("the system PATH was asked for %d times", added)
	}
	dir := filepath.Join(p.root(), "exports", "azure-cli", "az", v)
	w.eventually("the vault serves az", func() bool { return contents(filepath.Join(dir, "proxy")) != "" })

	// The helper finds the vault, and says it is not signed in.
	own := t.TempDir()
	if err := os.WriteFile(filepath.Join(own, "az.cmd"), []byte("@echo own az\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	az := func() string {
		c := exec.Command(bin, "group", "list")
		c.Env = append(os.Environ(), "CV_HOME="+p.root(), "USERPROFILE="+w.home, "AZURE_CONFIG_DIR=", "PATH="+own)
		out, _ := c.CombinedOutput()
		return string(out)
	}
	if out := az(); !strings.Contains(out, "vault "+v+" is not signed in to Azure") {
		t.Fatalf("az: %s", out)
	}

	proxy, err := url.Parse(strings.TrimSpace(contents(filepath.Join(dir, "proxy"))))
	if err != nil {
		t.Fatal(err)
	}
	// The daemon made it a moment ago, an hour back: the VM's clock is right.
	block, _ := pem.Decode([]byte(contents(filepath.Join(dir, "ca.pem"))))
	if block == nil {
		t.Fatal("ca.pem holds no certificate")
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if off := time.Since(ca.NotBefore.Add(time.Hour)); off < -5*time.Second || off > 3*time.Minute {
		t.Fatalf("the VM's clock is wrong: it made a certificate at %v", ca.NotBefore.Add(time.Hour))
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(contents(filepath.Join(dir, "ca.pem")))) {
		t.Fatal("ca.pem holds no certificate")
	}
	get := func(address string) (int, string) {
		t.Helper()
		tr := &http.Transport{Proxy: http.ProxyURL(proxy), TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		r, err := (&http.Client{Transport: tr, Timeout: time.Minute}).Get(address)
		if err != nil {
			t.Fatalf("GET %s: %v", address, err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		return r.StatusCode, string(b)
	}
	if code, body := get("https://management.azure.com/subscriptions?api-version=2022-12-01"); code != http.StatusUnauthorized || strings.Contains(body, "credential-vault") {
		t.Fatalf("Azure: %d\n%s", code, body)
	}
	const site = "https://example.com/"
	refused := func(when string) {
		t.Helper()
		if code, body := get(site); code != http.StatusForbidden || !strings.Contains(body, "no network rule for example.com:443") {
			t.Fatalf("%s: %d\n%s", when, code, body)
		}
	}
	refused("without a rule")
	var added2 struct {
		Rule struct {
			Host string `json:"host"`
		} `json:"rule"`
	}
	if raw := p.do("rules.add", map[string]any{"vault": v, "host": "example.com:443", "minutes": 10}); json.Unmarshal(raw, &added2) != nil || added2.Rule.Host == "" {
		t.Fatalf("rules.add: %s", raw)
	}
	if code, body := get(site); code != http.StatusOK || !strings.Contains(body, "Example Domain") {
		t.Fatalf("with a rule: %d\n%s", code, body)
	}
	p.do("rules.remove", map[string]any{"vault": v, "host": added2.Rule.Host})
	refused("after the rule")

	toggle(false)
	if out := az(); !strings.Contains(out, "own az") {
		t.Fatalf("switched off: %s", out)
	}
	toggle(true)
	p.do("vault.lock", map[string]any{"vault": v})
	if out := az(); !strings.Contains(out, "own az") {
		t.Fatalf("locked: %s", out)
	}
}
