//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A Mac program that opens many connections at once (a cluster watcher
// reading ~/.kube/config) must not break the vault: while they are held
// open, and after they close, a new kubectl request still gets an answer
// from the vault.
func TestChannelFloodKeepsVaultAnswering(t *testing.T) {
	buildOfficialPlugins(t)
	h := NewHarness(t)
	vault := "vflood"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	h.InstallPlugin(vault, "kubernetes")

	dir := filepath.Join(h.Root, "channels", vault, "kubernetes", "kubectl")
	var port string
	deadline := time.Now().Add(30 * time.Second)
	for {
		raw, _ := os.ReadFile(filepath.Join(dir, "port"))
		if port = strings.TrimSpace(string(raw)); port != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("no kubectl channel port")
		}
		time.Sleep(200 * time.Millisecond)
	}
	caPEM, err := os.ReadFile(filepath.Join(dir, "ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "127.0.0.1", NextProtos: []string{"http/1.1"}}
	addr := "127.0.0.1:" + port

	// kubed answers 404 for a cluster it does not have: that is the vault
	// itself answering.
	ask := func(label string, want int) {
		t.Helper()
		client := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}
		resp, err := client.Get("https://" + addr + "/no-such-cluster/version")
		if err != nil {
			t.Fatalf("%s: no answer from the vault: %v\naudit: %s", label, err, refusals(h.Root, vault))
		}
		resp.Body.Close()
		t.Logf("%s: HTTP %d", label, resp.StatusCode)
		if resp.StatusCode != want {
			t.Fatalf("%s: HTTP %d, want %d", label, resp.StatusCode, want)
		}
	}
	ask("before", http.StatusNotFound)

	n := 3000
	if v := os.Getenv("CV_FLOOD_CONNS"); v != "" {
		fmt.Sscan(v, &n)
	}
	var held []net.Conn
	failed := 0
	start := time.Now()
	for i := 0; i < n; i++ {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			failed++
			continue
		}
		// Start a request and leave it open, like a watch.
		fmt.Fprintf(c, "GET /no-such-cluster/api/v1/pods?watch=1 HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
		held = append(held, c)
	}
	t.Logf("held %d connections (%d failed) in %s", len(held), failed, time.Since(start).Round(time.Millisecond))
	time.Sleep(3 * time.Second)
	t.Logf("audit %s", refusals(h.Root, vault))
	ask("during", http.StatusNotFound) // 3000 held: carried as streams, still served
	// Past the cap sized by the vault's memory (4096 for 2 GB): "busy",
	// and the vault stays up.
	for i := 0; i < 1500; i++ {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, cfg)
		if err != nil {
			continue
		}
		fmt.Fprintf(c, "GET /no-such-cluster/api/v1/pods?watch=1 HTTP/1.1\r\nHost: %s\r\n\r\n", addr)
		held = append(held, c)
	}
	t.Logf("held %d connections", len(held))
	time.Sleep(time.Second)
	ask("over the cap", http.StatusServiceUnavailable)
	for _, c := range held {
		c.Close()
	}
	time.Sleep(2 * time.Second)
	ask("after", http.StatusNotFound)

	// kubectl's channel offers HTTP/2, so a client needs one connection
	// per cluster, not one per watch.
	h2 := &http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{cert}, ServerName: "127.0.0.1"}, ForceAttemptHTTP2: true}}
	resp, err := h2.Get("https://" + addr + "/no-such-cluster/version")
	if err != nil {
		t.Fatalf("http/2: %v", err)
	}
	resp.Body.Close()
	if resp.Proto != "HTTP/2.0" || resp.StatusCode != http.StatusNotFound {
		t.Fatalf("http/2: %s %d", resp.Proto, resp.StatusCode)
	}
}

// A vault whose machine stops on its own is shown locked, and unlocking
// boots it again.
func TestStoppedMachineLocksVault(t *testing.T) {
	h := NewHarness(t)
	vault := "vstop"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	m := h.Hyper.machine(vault)
	if m == nil {
		t.Fatal("no machine")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for h.vaultState(vault) != "locked" {
		if time.Now().After(deadline) {
			t.Fatalf("vault still %q after its machine stopped", h.vaultState(vault))
		}
		time.Sleep(100 * time.Millisecond)
	}
	h.Unlock(vault, "unlock "+vault+" again")
	if st := h.vaultState(vault); st != "open" {
		t.Fatalf("after unlock: %s", st)
	}
}

// refusals counts the channel refusal reasons in a vault's audit log.
func refusals(root, vault string) string {
	files, _ := filepath.Glob(filepath.Join(root, "audit", vault, "0*.jsonl"))
	counts := map[string]int{}
	for _, f := range files {
		raw, _ := os.ReadFile(f)
		for _, line := range strings.Split(string(raw), "\n") {
			if !strings.Contains(line, `"kind":"channel.`) {
				continue
			}
			var e struct {
				Kind   string            `json:"kind"`
				Fields map[string]string `json:"fields"`
			}
			if json.Unmarshal([]byte(line), &e) == nil {
				counts[e.Kind+"/"+e.Fields["reason"]+"/"+e.Fields["repeats"]]++
			}
		}
	}
	return fmt.Sprint(counts)
}
