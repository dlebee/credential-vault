//go:build fakes

package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/core/fakes/testhome"
	"github.com/dlebee/credential-vault/core/wasmhost"
)

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "cvuw")
	if err != nil {
		fmt.Fprintf(os.Stderr, "cv-uitest test cache: %v\n", err)
		os.Exit(1)
	}
	cache := filepath.Join(dir, "wazero")
	if err := os.Setenv("CV_UITEST_WAZERO_CACHE", cache); err != nil {
		fmt.Fprintf(os.Stderr, "cv-uitest test cache: %v\n", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	if err := wasmhost.UseCompilationCacheDir(cache); err != nil {
		fmt.Fprintf(os.Stderr, "cv-uitest test cache: %v\n", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	removeHome, err := testhome.Use() // never the real ~/.zshrc, ~/.gitconfig or ~/.kube
	if err != nil {
		fmt.Fprintf(os.Stderr, "cv-uitest test home: %v\n", err)
		_ = os.RemoveAll(dir)
		os.Exit(1)
	}
	code := m.Run()
	removeHome()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func uiDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.html"), []byte("<!doctype html><title>uitest</title>"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func startForTest(t *testing.T, seed string) (*harness, *front) {
	t.Helper()
	h, err := startHarness(uiDir(t), seed, "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = h.Close() })
	f, err := startFront(h)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return h, f
}

func TestStartPrintsLoopbackURL(t *testing.T) {
	h, f := startForTest(t, "empty")
	_ = h
	host, port, err := net.SplitHostPort(strings.TrimPrefix(f.URL(), "http://"))
	if err != nil {
		t.Fatal(err)
	}
	if host != "127.0.0.1" {
		t.Fatalf("bound %s", host)
	}
	if port == "" || port == "0" {
		t.Fatalf("port %s", port)
	}
	resp, err := http.Get(f.URL() + "/index.html")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "uitest") {
		t.Fatalf("ui %d %s", resp.StatusCode, body)
	}
}

func TestSeedEmpty(t *testing.T) {
	_, f := startForTest(t, "empty")
	got := wsCall(t, f, "1", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	res := got["result"].(map[string]any)
	vaults, _ := res["vaults"].([]any)
	if len(vaults) != 0 {
		t.Fatalf("empty seed vaults %v", vaults)
	}
	if res["setup"] != false {
		t.Fatalf("empty seed setup %v", res["setup"])
	}
}

func TestSeedSetupDone(t *testing.T) {
	_, f := startForTest(t, "setup-done")
	got := wsCall(t, f, "1", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	res := got["result"].(map[string]any)
	vaults, _ := res["vaults"].([]any)
	if len(vaults) != 0 {
		t.Fatalf("setup-done seed vaults %v", vaults)
	}
	if res["setup"] != true {
		t.Fatalf("setup-done seed setup %v", res["setup"])
	}
}

func TestSeedTwoVaults(t *testing.T) {
	_, f := startForTest(t, "two-vaults")
	got := wsCall(t, f, "1", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	res := got["result"].(map[string]any)
	vaults := res["vaults"].([]any)
	if len(vaults) != 2 {
		t.Fatalf("want 2 vaults, got %v", vaults)
	}
	states := map[string]string{}
	for _, v := range vaults {
		m := v.(map[string]any)
		states[m["name"].(string)] = m["state"].(string)
	}
	if states["prod"] != "open" {
		t.Fatalf("prod state %v", states)
	}
	if states["staging"] != "locked" {
		t.Fatalf("staging state %v", states)
	}
	got = wsCall(t, f, "2", "plugin.installed", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("installed %v", got)
	}
	blob, _ := json.Marshal(got["result"])
	for _, id := range []string{"kubernetes", "git", "azure-cli"} {
		if !strings.Contains(string(blob), id) {
			t.Fatalf("missing %s in %s", id, blob)
		}
	}
}

func TestSeedAllPlugins(t *testing.T) {
	_, f := startForTest(t, "all-plugins")
	got := wsCall(t, f, "1", "plugin.installed", `{"vault":"prod"}`)
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	blob, _ := json.Marshal(got["result"])
	for _, id := range pluginIDs {
		if !strings.Contains(string(blob), id) {
			t.Fatalf("missing %s in %s", id, blob)
		}
	}
	got = wsCall(t, f, "2", "plugin.view", `{"vault":"prod","plugin":"linode"}`)
	if got["ok"] != true {
		t.Fatalf("linode view %v", got)
	}
	view, _ := json.Marshal(got["result"])
	if !strings.Contains(string(view), "Signed in") {
		t.Fatalf("linode not signed in: %s", view)
	}
	if strings.Contains(string(view), "linode-lab") {
		t.Fatal("linode token in view")
	}
}

func TestSeedRecovery(t *testing.T) {
	h, f := startForTest(t, "recovery")
	codes := h.Prompt.ShownCodes()
	if len(codes) == 0 {
		t.Fatal("recovery code was not shown at create")
	}
	got := wsCall(t, f, "1", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
	postJSON(t, f.URL()+"/__test/recovery", map[string]any{"code": string(codes[0])})
	if err := h.scriptApprove(1); err != nil {
		t.Fatal(err)
	}
	got = wsCall(t, f, "2", "vault.recover", `{"method":"touchid"}`)
	if got["ok"] != true {
		t.Fatalf("recover %v", got)
	}
}

func TestBridgeRoundTrip(t *testing.T) {
	_, f := startForTest(t, "empty")
	got := wsCall(t, f, "list", "vault.list", "{}")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
}

func TestControlTouchID(t *testing.T) {
	_, f := startForTest(t, "setup-done")
	postJSON(t, f.URL()+"/__test/touchid", map[string]any{"answer": "approve"})
	if got := wsCall(t, f, "c", "vault.create", `{"name":"prod","unlockFor":"15m"}`); got["ok"] != true {
		t.Fatalf("create %v", got)
	}
	postJSON(t, f.URL()+"/__test/touchid", map[string]any{"answer": "approve"})
	if got := wsCall(t, f, "u", "vault.unlock", `{"vault":"prod"}`); got["ok"] != true {
		t.Fatalf("unlock %v", got)
	}
	reasons := getJSON(t, f.URL()+"/__test/touchid")
	blob, _ := json.Marshal(reasons)
	if !strings.Contains(string(blob), "Unlock vault prod") {
		t.Fatalf("reasons %s", blob)
	}

	if got := wsCall(t, f, "l", "vault.lock", `{"vault":"prod"}`); got["ok"] != true {
		t.Fatalf("lock %v", got)
	}
	postJSON(t, f.URL()+"/__test/touchid", map[string]any{"answer": "cancel"})
	if got := wsCall(t, f, "u2", "vault.unlock", `{"vault":"prod"}`); got["ok"] == true {
		t.Fatalf("cancel should refuse unlock: %v", got)
	}
	postJSON(t, f.URL()+"/__test/touchid", map[string]any{"answer": "timeout"})
	if got := wsCall(t, f, "u3", "vault.unlock", `{"vault":"prod"}`); got["ok"] == true {
		t.Fatalf("timeout should refuse unlock: %v", got)
	}
}

func TestControlSecretRecoveryClock(t *testing.T) {
	h, f := startForTest(t, "recovery")
	postJSON(t, f.URL()+"/__test/secret", map[string]any{"token": "linode-lab"})
	postJSON(t, f.URL()+"/__test/recovery", map[string]any{"code": "AAAA-BBBB"})
	postJSON(t, f.URL()+"/__test/clock", map[string]any{"advance": "13m"})
	if h.Clock.Now().Before(time.Date(2026, 12, 18, 15, 12, 0, 0, time.UTC)) {
		t.Fatalf("clock %s", h.Clock.Now())
	}
	prompt := getJSON(t, f.URL()+"/__test/prompt")
	if _, ok := prompt["recoveryCodes"]; !ok {
		t.Fatalf("prompt %v", prompt)
	}
	if _, ok := prompt["pairingCodes"]; !ok {
		t.Fatalf("prompt missing pairingCodes: %v", prompt)
	}
	health := getJSON(t, f.URL()+"/__test/health")
	if health["seed"] != "recovery" {
		t.Fatalf("health %v", health)
	}
}

func TestControlChannels(t *testing.T) {
	_, f := startForTest(t, "two-vaults")
	info := getJSON(t, f.URL()+"/__test/channels?vault=prod&plugin=kubernetes&channel=kubectl")
	if info["port"] == nil || info["port"] == "" {
		t.Fatalf("channel %v", info)
	}
}

func TestRefusesNonLoopbackHost(t *testing.T) {
	_, f := startForTest(t, "empty")
	req, err := http.NewRequest(http.MethodGet, f.URL()+"/__test/health", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "example.com"
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d", resp.StatusCode)
	}

	req, err = http.NewRequest(http.MethodGet, f.URL()+"/index.html", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = "evil.example"
	resp, err = http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("ui host status %d", resp.StatusCode)
	}
}

func TestUnknownSeed(t *testing.T) {
	_, err := startHarness(uiDir(t), "nope", "")
	if err == nil {
		t.Fatal("expected error")
	}
}

func TestNofakesBuild(t *testing.T) {
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "build", "-o", filepath.Join(t.TempDir(), "cv-uitest"), "./cmd/cv-uitest")
	cmd.Dir = root
	cmd.Env = append(os.Environ(), "GOFLAGS=", "GOFLAGS=-tags=")
	out, err := cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("untagged build succeeded: %s", out)
	}
	text := string(out)
	if !strings.Contains(text, "build constraints exclude all Go files") && !strings.Contains(text, "no Go files") && !strings.Contains(text, "no non-test Go files") {
		t.Fatalf("unexpected untagged build error: %s", text)
	}

	check := exec.Command("sh", "core/bridge/wstest/scripts/check-nofakes.sh")
	check.Dir = root
	if b, err := check.CombinedOutput(); err != nil {
		t.Fatalf("check-nofakes: %v\n%s", err, b)
	}
}

func TestMainFlags(t *testing.T) {
	if err := run([]string{"-seed", "empty"}); err == nil {
		t.Fatal("missing -ui")
	}
	if err := run([]string{"-ui", uiDir(t), "-addr", "0.0.0.0:0"}); err == nil {
		t.Fatal("non-loopback addr")
	}
	if err := run([]string{"-seed-to", t.TempDir(), "-from", t.TempDir(), "-seed", "empty"}); err == nil {
		t.Fatal("seed-to with from")
	}
}

func TestSnapshotMatchesFreshSeed(t *testing.T) {
	ui := uiDir(t)
	for _, seed := range []string{"empty", "two-vaults", "all-plugins", "recovery"} {
		t.Run(seed, func(t *testing.T) {
			fresh, err := startHarness(ui, seed, "")
			if err != nil {
				t.Fatal(err)
			}
			freshRoot := fresh.Root
			want := captureSeedState(t, fresh)
			_ = fresh.Close()

			snap, err := os.MkdirTemp("/tmp", "cvus")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(snap) })
			if err := seedSnapshot(seed, "", snap); err != nil {
				t.Fatal(err)
			}

			start := time.Now()
			gotH, err := startHarnessFrom(ui, seed, "", snap)
			ready := time.Since(start)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = gotH.Close() })
			if !raceEnabled && ready > 5*time.Second {
				t.Fatalf("snapshot restore for %s took %s, want under 5s", seed, ready)
			}
			got := captureSeedState(t, gotH)
			wantViews := normalizeViews(want["views"].(map[string]string), freshRoot)
			gotViews := normalizeViews(got["views"].(map[string]string), gotH.Root)
			if !reflect.DeepEqual(want["vaults"], got["vaults"]) ||
				!reflect.DeepEqual(want["installed"], got["installed"]) ||
				!reflect.DeepEqual(wantViews, gotViews) {
				t.Fatalf("snapshot state mismatch\nfresh: %#v\nfrom:  %#v", want, got)
			}
			if seed == "recovery" {
				codes, _ := got["codes"].([]string)
				if len(codes) == 0 {
					t.Fatal("snapshot restore lost recovery codes")
				}
			}
		})
	}
}

func captureSeedState(t *testing.T, h *harness) map[string]any {
	t.Helper()
	list, err := h.Engine.ListVaults()
	if err != nil {
		t.Fatal(err)
	}
	vaults := make([]map[string]string, 0, len(list))
	installed := map[string][]string{}
	views := map[string]string{}
	for _, v := range list {
		vaults = append(vaults, map[string]string{"name": v.Name, "state": v.State})
		recs, err := h.Engine.Installed(v.Name)
		if err != nil {
			t.Fatal(err)
		}
		ids := make([]string, 0, len(recs))
		for _, rec := range recs {
			ids = append(ids, rec.ID)
			if v.State == "open" {
				view, err := h.Engine.PluginView(context.Background(), v.Name, rec.ID)
				if err != nil {
					t.Fatalf("view %s/%s: %v", v.Name, rec.ID, err)
				}
				views[v.Name+"/"+rec.ID] = string(view)
			}
		}
		installed[v.Name] = ids
	}
	codes := make([]string, 0)
	for _, c := range h.Prompt.ShownCodes() {
		codes = append(codes, string(c))
	}
	return map[string]any{
		"vaults":    vaults,
		"installed": installed,
		"views":     views,
		"codes":     codes,
	}
}

// sshKeyRE is the SSH plugin's seeded key, a new one for each seed.
var sshKeyRE = regexp.MustCompile(`SHA256:[A-Za-z0-9+/]{43}|ssh-ed25519 [A-Za-z0-9+/=]+`)

// vaultUserRE is the administrator Kevaso Admin's sign-in makes, a new one for
// each seed too.
var vaultUserRE = regexp.MustCompile(`credential-vault-[a-z0-9]{10}`)

func normalizeViews(views map[string]string, root string) map[string]string {
	out := make(map[string]string, len(views))
	for k, v := range views {
		v = strings.ReplaceAll(v, root, "$ROOT")
		if strings.HasSuffix(k, "/ssh") {
			v = sshKeyRE.ReplaceAllString(v, "$$KEY")
		}
		if strings.HasSuffix(k, "/kevaso-admin") {
			v = vaultUserRE.ReplaceAllString(v, "$$USER")
		}
		out[k] = v
	}
	return out
}

func wsCall(t *testing.T, f *front, id, cmd, args string) map[string]any {
	t.Helper()
	addr := strings.TrimPrefix(f.URL(), "http://")
	conn := dialWS(t, addr, f.URL())
	defer conn.Close()
	payload := []byte(`{"id":"` + id + `","cmd":"` + cmd + `","args":` + args + `}`)
	writeClientText(t, conn, payload)
	deadline := time.Now().Add(45 * time.Second)
	for time.Now().Before(deadline) {
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		raw := readServerText(t, conn)
		var msg map[string]any
		if err := json.Unmarshal(raw, &msg); err != nil {
			t.Fatal(err)
		}
		if msg["id"] == id {
			return msg
		}
	}
	t.Fatalf("no reply for %s", cmd)
	return nil
}

func postJSON(t *testing.T, url string, body map[string]any) map[string]any {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("POST %s: %d %s", url, resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func getJSON(t *testing.T, url string) map[string]any {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		t.Fatalf("GET %s: %d %s", url, resp.StatusCode, raw)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func dialWS(t *testing.T, addr, origin string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	req := "GET /bridge HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(key) + "\r\n" +
		"Origin: " + origin + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(status, "101") {
		t.Fatalf("handshake %s", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}
	return &bufConn{Conn: conn, r: br}
}

type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufConn) Read(p []byte) (int, error) { return c.r.Read(p) }

func writeClientText(t *testing.T, conn net.Conn, payload []byte) {
	t.Helper()
	mask := [4]byte{1, 2, 3, 4}
	n := len(payload)
	if n >= 126 {
		t.Fatal("payload too big")
	}
	hdr := []byte{0x81, 0x80 | byte(n)}
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	if _, err := conn.Write(append(append(hdr, mask[:]...), masked...)); err != nil {
		t.Fatal(err)
	}
}

func readServerText(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		t.Fatal(err)
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(conn, ext[:]); err != nil {
			t.Fatal(err)
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	if n == 127 {
		t.Fatal("frame too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(conn, payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func TestParallelSnapshotKeepsPluginsRunning(t *testing.T) {
	bin := buildUitestBin(t)
	ui := uiDir(t)
	snap, err := os.MkdirTemp("/tmp", "cvus")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(snap) })
	if err := seedSnapshot("all-plugins", "", snap); err != nil {
		t.Fatal(err)
	}

	const n = 3
	errCh := make(chan error, n)
	for i := 0; i < n; i++ {
		go func() {
			errCh <- checkParallelSnapshotProc(bin, ui, snap)
		}()
	}
	for i := 0; i < n; i++ {
		if err := <-errCh; err != nil {
			t.Fatal(err)
		}
	}
}

func checkParallelSnapshotProc(bin, ui, snap string) error {
	tmp, err := os.MkdirTemp("/tmp", "cvut")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	cmd := exec.Command(bin, "-ui", ui, "-seed", "all-plugins", "-from", snap, "-addr", "127.0.0.1:0")
	cmd.Env = append(os.Environ(), "TMPDIR="+tmp, "TMP="+tmp, "TEMP="+tmp)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	defer stdin.Close()
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		return err
	}
	defer func() {
		_ = stdin.Close()
		_ = cmd.Wait()
	}()
	urlCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "CV_UITEST_URL=") {
				urlCh <- strings.TrimPrefix(line, "CV_UITEST_URL=")
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
			return
		}
		errCh <- io.EOF
	}()
	var rawURL string
	select {
	case rawURL = <-urlCh:
	case err := <-errCh:
		_ = cmd.Process.Kill()
		return fmt.Errorf("cv-uitest did not print URL: %v", err)
	case <-time.After(60 * time.Second):
		_ = cmd.Process.Kill()
		return fmt.Errorf("cv-uitest did not print URL")
	}
	addr := strings.TrimPrefix(rawURL, "http://")
	conn, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	key := make([]byte, 16)
	if _, err := rand.Read(key); err != nil {
		return err
	}
	req := "GET /bridge HTTP/1.1\r\n" +
		"Host: " + addr + "\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Version: 13\r\n" +
		"Sec-WebSocket-Key: " + base64.StdEncoding.EncodeToString(key) + "\r\n" +
		"Origin: " + rawURL + "\r\n\r\n"
	if _, err := io.WriteString(conn, req); err != nil {
		return err
	}
	br := bufio.NewReader(conn)
	status, err := br.ReadString('\n')
	if err != nil {
		return err
	}
	if !strings.Contains(status, "101") {
		return fmt.Errorf("handshake %s", status)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return err
		}
		if line == "\r\n" {
			break
		}
	}
	ws := &bufConn{Conn: conn, r: br}
	for i, plugin := range []string{"git", "kubernetes"} {
		id := fmt.Sprintf("%d", i+1)
		payload := []byte(`{"id":"` + id + `","cmd":"plugin.view","args":{"vault":"prod","plugin":"` + plugin + `"}}`)
		if err := writeClientTextErr(ws, payload); err != nil {
			return err
		}
		deadline := time.Now().Add(15 * time.Second)
		var got map[string]any
		for time.Now().Before(deadline) {
			_ = ws.SetReadDeadline(time.Now().Add(5 * time.Second))
			raw, err := readServerTextErr(ws)
			if err != nil {
				return err
			}
			var msg map[string]any
			if err := json.Unmarshal(raw, &msg); err != nil {
				return err
			}
			if msg["id"] == id {
				got = msg
				break
			}
		}
		if got == nil {
			return fmt.Errorf("no reply for %s", plugin)
		}
		body, _ := json.Marshal(got)
		if strings.Contains(string(body), "plugin is not running") {
			return fmt.Errorf("%s view: %s", plugin, body)
		}
		if got["ok"] != true {
			return fmt.Errorf("%s view: %s", plugin, body)
		}
	}
	return nil
}

func writeClientTextErr(conn net.Conn, payload []byte) error {
	mask := [4]byte{1, 2, 3, 4}
	n := len(payload)
	if n >= 126 {
		return fmt.Errorf("payload too big")
	}
	hdr := []byte{0x81, 0x80 | byte(n)}
	masked := make([]byte, n)
	for i := range payload {
		masked[i] = payload[i] ^ mask[i%4]
	}
	_, err := conn.Write(append(append(hdr, mask[:]...), masked...))
	return err
}

func readServerTextErr(conn net.Conn) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return nil, err
	}
	n := int(hdr[1] & 0x7f)
	if n == 126 {
		var ext [2]byte
		if _, err := io.ReadFull(conn, ext[:]); err != nil {
			return nil, err
		}
		n = int(binary.BigEndian.Uint16(ext[:]))
	}
	if n == 127 {
		return nil, fmt.Errorf("frame too large")
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

func TestHealthLoopback(t *testing.T) {
	_, f := startForTest(t, "empty")
	got := getJSON(t, f.URL()+"/__test/health")
	if got["ok"] != true {
		t.Fatalf("%v", got)
	}
}

func buildUitestBin(t *testing.T) string {
	t.Helper()
	root, err := repoRoot()
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(t.TempDir(), "cv-uitest")
	cmd := exec.Command("go", "build", "-buildvcs=false", "-tags", "fakes", "-o", bin, "./cmd/cv-uitest")
	cmd.Dir = root
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build cv-uitest: %v\n%s", err, out)
	}
	return bin
}

func startUitestBin(t *testing.T, bin string) (*exec.Cmd, io.WriteCloser, string) {
	t.Helper()
	cmd := exec.Command(bin, "-ui", uiDir(t), "-seed", "empty", "-addr", "127.0.0.1:0", "-tag", "cv-uitest-gotest")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = stdin.Close()
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
	})
	urlCh := make(chan string, 1)
	errCh := make(chan error, 1)
	go func() {
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if strings.HasPrefix(line, "CV_UITEST_URL=") {
				urlCh <- strings.TrimPrefix(line, "CV_UITEST_URL=")
				return
			}
		}
		if err := sc.Err(); err != nil {
			errCh <- err
			return
		}
		errCh <- io.EOF
	}()
	select {
	case url := <-urlCh:
		return cmd, stdin, url
	case err := <-errCh:
		t.Fatalf("cv-uitest did not print URL: %v", err)
	case <-time.After(60 * time.Second):
		t.Fatal("cv-uitest did not print URL")
	}
	return nil, nil, ""
}

func waitExit(t *testing.T, cmd *exec.Cmd, d time.Duration) {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(d):
		_ = cmd.Process.Kill()
		t.Fatalf("cv-uitest did not exit within %s", d)
	}
}

func TestBinarySIGTERMExits(t *testing.T) {
	bin := buildUitestBin(t)
	cmd, stdin, _ := startUitestBin(t, bin)
	defer stdin.Close()
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	waitExit(t, cmd, 3*time.Second)
}

func TestBinaryStdinCloseExits(t *testing.T) {
	bin := buildUitestBin(t)
	cmd, stdin, _ := startUitestBin(t, bin)
	if err := stdin.Close(); err != nil {
		t.Fatal(err)
	}
	waitExit(t, cmd, 3*time.Second)
}
