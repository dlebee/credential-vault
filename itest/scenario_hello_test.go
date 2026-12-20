//go:build fakes

package itest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/audit"
	inetfake "github.com/dlebee/credential-vault/core/fakes/internet"
	"github.com/dlebee/credential-vault/core/installer"
	"github.com/dlebee/credential-vault/core/ports/biometric"
	"github.com/dlebee/credential-vault/core/ports/releases"
	"github.com/dlebee/credential-vault/core/rules"
	"github.com/dlebee/credential-vault/spec/protocol"
)

func TestScenarioCreateUnlock(t *testing.T) {
	h := NewHarness(t)
	h.CreateVault("prod")
	h.Approve(1)
	if err := h.Engine.Unlock(context.Background(), "prod", "unlock prod", 0); err != nil {
		t.Fatal(err)
	}
	reqs := h.Bio.Requests()
	if len(reqs) == 0 || reqs[len(reqs)-1].Reason != "unlock prod" {
		t.Fatalf("yes reason %+v", reqs)
	}
	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}

	if err := h.Bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.Unlock(context.Background(), "prod", "unlock prod after no", 0); err == nil {
		t.Fatal("cancelled unlock succeeded")
	}
	reqs = h.Bio.Requests()
	if reqs[len(reqs)-1].Reason != "unlock prod after no" {
		t.Fatalf("no reason %+v", reqs[len(reqs)-1])
	}

	if err := h.Bio.Script(biometric.TimedOut); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.Unlock(context.Background(), "prod", "unlock prod after timeout", 0); err == nil {
		t.Fatal("timed out unlock succeeded")
	}
	reqs = h.Bio.Requests()
	if reqs[len(reqs)-1].Reason != "unlock prod after timeout" {
		t.Fatalf("timeout reason %+v", reqs[len(reqs)-1])
	}
}

func TestScenarioInstallHello(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)

	changed := copyDir(t, h.Dist("hello"))
	p := filepath.Join(changed, "plugin.wasm")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	b[len(b)-1] ^= 0xff
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Engine.Plan(context.Background(), PluginSource("hello", changed), "prod", nil); err == nil {
		t.Fatal("changed asset planned")
	}

	missing := copyDir(t, h.Dist("hello"))
	if err := os.Remove(filepath.Join(missing, "SHA256SUMS")); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Engine.Plan(context.Background(), PluginSource("hello", missing), "prod", nil); err == nil {
		t.Fatal("missing checksum planned")
	}

	src := installer.Source{
		Repo:   releases.Repo{Owner: "acme", Name: "other", Path: "plugins/hello"},
		Folder: &releases.LocalFolder{Dir: h.Dist("hello")},
	}
	if _, err := h.Engine.Plan(context.Background(), src, "prod", nil); err == nil {
		t.Fatal("mismatched repository planned")
	}
}

func TestScenarioHelloTab(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	view := h.View("prod", "hello")
	if !strings.Contains(string(view), "ready") {
		t.Fatalf("view %s", view)
	}
	view = h.Click("prod", "hello", "check")
	if !strings.Contains(string(view), "checking") {
		t.Fatalf("busy view %s", view)
	}
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginView(context.Background(), "prod", "hello")
		return err == nil && strings.Contains(string(v), "pong")
	})

	cli, addr := h.DialChannel("prod", "hello", "api", true)
	resp, err := cli.Get(addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "hello from prod\n" {
		t.Fatalf("body %q", body)
	}

	bad, _ := h.DialChannel("prod", "hello", "api", false)
	if _, err := bad.Get(addr + "/"); err == nil {
		t.Fatal("request without client certificate succeeded")
	}

	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	if _, err := cli.Get(addr + "/"); err == nil {
		t.Fatal("channel worked after lock")
	}
}

func TestScenarioLockChannel(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	conn := holdHelloChannel(t, h)
	defer conn.Close()

	cut := make(chan error, 1)
	go func() {
		buf := make([]byte, 1)
		_, err := conn.Read(buf)
		cut <- err
	}()
	select {
	case err := <-cut:
		t.Fatalf("channel connection ended before lock: %v", err)
	case <-time.After(150 * time.Millisecond):
	}

	if err := h.Engine.Lock("prod"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-cut:
		if err == nil {
			t.Fatal("open channel connection stayed readable after lock")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("open channel connection was not cut after lock")
	}
	entries := h.Audit("prod")
	if !hasKind(entries, "channel.close") {
		t.Fatalf("missing channel.close: %+v", kindsOf(entries))
	}
}

func holdHelloChannel(t *testing.T, h *Harness) net.Conn {
	t.Helper()
	addr, ca, cert, key := h.ChannelFiles("prod", "hello", "api")
	pool := x509.NewCertPool()
	pemBytes, err := os.ReadFile(ca)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.AppendCertsFromPEM(pemBytes) {
		t.Fatal("ca pem")
	}
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	host := strings.TrimPrefix(addr, "https://")
	conn, err := tls.Dial("tcp", host, &tls.Config{
		RootCAs: pool, Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\nConnection: keep-alive\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	_ = conn.SetReadDeadline(time.Time{})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(buf[:n]), "hello from prod") {
		t.Fatalf("channel body %q", buf[:n])
	}
	return conn
}

func TestScenarioUpdateHost(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()
	folder := copyDir(t, h.Dist("hello"))
	h.InstallPlugin("prod", "hello", folder, nil)
	before := h.Rules("prod")

	yamlPath := filepath.Join(folder, "cvplugin.yaml")
	yaml, err := os.ReadFile(yamlPath)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(yaml), `version: "0.1.0"`, `version: "0.1.1"`, 1)
	text = strings.Replace(text, "    - api.github.com:443\n", "    - api.github.com:443\n    - example.com:443\n", 1)
	if err := os.WriteFile(yamlPath, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	rewriteRelease(t, folder)

	up, err := h.Engine.Update(context.Background(), "prod", "hello")
	if err != nil {
		t.Fatal(err)
	}
	if len(up.Diff.NewHosts) != 1 || up.Diff.NewHosts[0] != "example.com:443" {
		t.Fatalf("new hosts %v", up.Diff.NewHosts)
	}
	if err := h.Bio.Script(biometric.Cancelled); err != nil {
		t.Fatal(err)
	}
	if err := h.Engine.Install(context.Background(), up.Plan, installer.Choices{}, "Update Hello in vault prod."); err == nil {
		t.Fatal("cancelled update applied")
	}
	recs, err := h.Engine.Installed("prod")
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || recs[0].Version != "0.1.0" {
		t.Fatalf("version after cancel %+v", recs)
	}
	after := h.Rules("prod")
	if hasHost(after, "example.com:443") {
		t.Fatal("new host kept after cancel")
	}
	if !hasHost(before, "api.github.com:443") || !hasHost(after, "api.github.com:443") {
		t.Fatalf("old rules before=%v after=%v", before, after)
	}
}

func TestScenarioRemovePlugin(t *testing.T) {
	h := NewHarness(t)
	h.CreateAndUnlock()

	h.InstallPlugin("prod", "github-cli", h.Dist("github-cli"), nil)
	view := h.Click("prod", "github-cli", "github-sign-in")
	if !strings.Contains(string(view), inetfake.GitHubUserCode) {
		t.Fatalf("device code view %s", view)
	}
	if err := h.Inet.ApproveGitHub(); err != nil {
		t.Fatal(err)
	}
	h.WaitUntil(func() bool {
		v, err := h.Engine.PluginEvent(context.Background(), "prod", "github-cli", protocol.UIParams{Kind: protocol.UIClick, ID: "github-refresh"})
		if err != nil {
			return false
		}
		view = v
		return strings.Contains(string(v), "Signed in to GitHub")
	})
	ghLock := findNamed(t, filepath.Join(h.Root, "plugins", "prod", "github-cli"), "tools.lock")
	if ghLock == "" {
		t.Fatal("github-cli tools.lock missing after install")
	}
	ghSignIn := findNamed(t, h.GuestDir("prod"), "standin-accounts.json")
	if ghSignIn == "" {
		ghSignIn = findNamed(t, h.GuestDir("prod"), "hosts.yml")
	}
	if ghSignIn == "" {
		t.Fatal("github-cli sign-in file missing after sign-in")
	}
	if !hasHost(h.Rules("prod"), "github.com:443") {
		t.Fatal("github-cli rules missing after install")
	}

	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	_ = h.Click("prod", "hello", "export")
	helloExport := filepath.Join(h.Root, "exports", "hello", "hello", "prod.txt")
	h.WaitUntil(func() bool {
		_, err := os.Stat(helloExport)
		return err == nil
	})

	h.Approve(1)
	if err := h.Engine.Remove(context.Background(), "prod", "github-cli", "Remove GitHub CLI from vault prod."); err != nil {
		t.Fatal(err)
	}
	if pluginInstalled(t, h, "github-cli") {
		t.Fatal("github-cli still installed")
	}
	if _, err := os.Stat(ghLock); err == nil {
		t.Fatal("github-cli tools.lock still present after Remove")
	}
	if findNamed(t, filepath.Join(h.Root, "plugins", "prod", "github-cli"), "tools.lock") != "" {
		t.Fatal("github-cli tools still present after Remove")
	}
	if _, err := h.Engine.PluginView(context.Background(), "prod", "github-cli"); err == nil {
		left, _ := h.Engine.PluginView(context.Background(), "prod", "github-cli")
		if strings.Contains(string(left), "Signed in to GitHub") || strings.Contains(string(left), "lab-user") {
			t.Fatalf("github-cli sign-in still visible after Remove: %s", left)
		}
	}
	// gh keeps its file in the vault's shared home; removing the plugin
	// signs every account out through gh, so no account is left in it.
	t.Run("signed out", func(t *testing.T) {
		for _, name := range []string{"standin-accounts.json", "hosts.yml"} {
			path := findNamed(t, h.GuestDir("prod"), name)
			if path == "" {
				continue
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(raw), "lab-user") {
				t.Fatalf("github-cli account still signed in after Remove: %s", raw)
			}
		}
		_ = ghSignIn
	})
	if _, err := os.Stat(filepath.Join(h.Root, "store", "prod", "github-cli.json")); err == nil {
		t.Fatal("github-cli store still present after Remove")
	}
	if hasHost(h.Rules("prod"), "github.com:443") {
		t.Fatal("github-cli rules still present after Remove")
	}

	h.Approve(1)
	if err := h.Engine.Remove(context.Background(), "prod", "hello", "Remove Hello from vault prod."); err != nil {
		t.Fatal(err)
	}
	if pluginInstalled(t, h, "hello") {
		t.Fatal("hello still installed")
	}
	if hasHost(h.Rules("prod"), "api.github.com:443") {
		t.Fatal("hello rules still present")
	}
	if _, err := os.Stat(helloExport); err == nil {
		t.Fatal("hello export still present after Remove")
	}
	if _, err := os.Stat(filepath.Join(h.Root, "exports", "hello")); err == nil {
		t.Fatal("hello export folder still present after Remove")
	}
	if !hasKind(h.Audit("prod"), "plugin.remove") {
		t.Fatalf("missing plugin.remove: %+v", kindsOf(h.Audit("prod")))
	}

	h.InstallPlugin("prod", "hello", h.Dist("hello"), nil)
	_ = h.Click("prod", "hello", "export")
	h.WaitUntil(func() bool {
		_, err := os.Stat(helloExport)
		return err == nil
	})
	h.Approve(1)
	destroyErr := h.Engine.Destroy(context.Background(), "prod", "Destroy vault prod.")
	t.Run("destroy exports", func(t *testing.T) {
		if destroyErr != nil {
			t.Fatalf("Destroy: %v", destroyErr)
		}
		if _, err := os.Stat(helloExport); err == nil {
			t.Fatal("per-vault hello export still present after Destroy")
		}
	})
}

func kindsOf(entries []audit.Entry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Kind)
	}
	return out
}

func hasHost(list []rules.Rule, host string) bool {
	for _, r := range list {
		if r.Host == host {
			return true
		}
	}
	return false
}
