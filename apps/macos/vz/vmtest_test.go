//go:build vmtest && darwin && cgo

package vz_test

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/macos/vz"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/spec/wire"
)

func TestVaultVM(t *testing.T) {
	images := imagesDir(t)
	hello := helloDaemon(t)
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}

	h := vz.New(vz.Config{
		Images:    images,
		LogDir:    dir,
		DiskBytes: 64 << 20,
	})
	spec := vm.Spec{
		Vault:    "prod",
		MemoryMB: 512,
		CPUs:     1,
		DiskPath: filepath.Join(dir, "disk.img"),
		DiskKey:  key,
	}
	got, err := h.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	m := got.(*vz.Machine)
	ln, err := m.Listen(vm.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	t0 := time.Now()
	if err := m.Start(ctx); err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	boot := time.Since(t0)
	t.Logf("boot time: %v", boot.Round(time.Millisecond))

	st := agentStatus(t, m)
	if !st.Unlocked || st.Vault != "prod" {
		t.Fatalf("status %+v", st)
	}

	pushDaemon(t, m, hello)
	startHello(t, m)

	pingHello(t, m)
	readHelloChannel(t, m)

	stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
	if err := m.Stop(stopCtx); err != nil {
		stopCancel()
		t.Fatal(err)
	}
	stopCancel()
	select {
	case <-m.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done stayed open after Stop")
	}

	got, err = h.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	m2 := got.(*vz.Machine)
	if err := m2.Start(ctx); err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	if err := m2.Crash(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m2.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("Done stayed open after crash")
	}
	if _, err := m2.Dial(context.Background(), agent.DefaultVsockPort); err == nil {
		t.Fatal("Dial succeeded after crash")
	}
}

func TestGuestHaltReportsDone(t *testing.T) {
	m, dir, boot := bootVault(t, "halt")
	t.Logf("boot time: %v", boot.Round(time.Millisecond))
	c, err := m.Dial(context.Background(), 1032)
	if err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	_ = c.Close()
	select {
	case <-m.Done():
	case <-time.After(15 * time.Second):
		dumpConsole(t, dir)
		t.Fatal("Done stayed open after the guest halted")
	}
	if m.State() != vm.Stopped {
		t.Fatalf("state %s", m.State())
	}
}

func TestGracefulStopBeforeForce(t *testing.T) {
	m, dir, boot := bootVault(t, "stop")
	t.Logf("boot time: %v", boot.Round(time.Millisecond))
	t0 := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := m.Stop(ctx); err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	elapsed := time.Since(t0)
	t.Logf("graceful stop: %v", elapsed.Round(time.Millisecond))
	if elapsed >= vm.StopGrace {
		t.Fatalf("Stop took %v, want less than force timeout %v", elapsed, vm.StopGrace)
	}
	select {
	case <-m.Done():
	default:
		t.Fatal("Done stayed open after Stop")
	}
}

func bootVault(t *testing.T, vault string) (*vz.Machine, string, time.Duration) {
	t.Helper()
	images := imagesDir(t)
	dir := t.TempDir()
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	h := vz.New(vz.Config{
		Images:    images,
		LogDir:    dir,
		DiskBytes: 64 << 20,
	})
	spec := vm.Spec{
		Vault:    vault,
		MemoryMB: 512,
		CPUs:     1,
		DiskPath: filepath.Join(dir, "disk.img"),
		DiskKey:  key,
	}
	got, err := h.Create(context.Background(), spec)
	if err != nil {
		t.Fatal(err)
	}
	m := got.(*vz.Machine)
	ln, err := m.Listen(vm.EgressPort)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	t0 := time.Now()
	if err := m.Start(ctx); err != nil {
		dumpConsole(t, dir)
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stopCtx, stopCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer stopCancel()
		_ = m.Stop(stopCtx)
	})
	return m, dir, time.Since(t0)
}

func imagesDir(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	dir := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "images", "out"))
	if _, err := os.Stat(filepath.Join(dir, "initramfs.gz")); err != nil {
		t.Fatalf("no vault images in %s; run make -C apps/macos/images", dir)
	}
	return dir
}

func helloDaemon(t *testing.T) []byte {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	name := "hellod-linux-" + runtime.GOARCH
	path := filepath.Clean(filepath.Join(filepath.Dir(file), "..", "..", "..", "plugins", "hello", "dist", name))
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("hello daemon %s: %v (run make -C plugins/hello)", path, err)
	}
	return b
}

func agentStatus(t *testing.T, m vm.Machine) agent.Status {
	t.Helper()
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(c, "{\"op\":\"status\"}\n"); err != nil {
		t.Fatal(err)
	}
	var st agent.Status
	if err := json.NewDecoder(c).Decode(&st); err != nil {
		t.Fatal(err)
	}
	return st
}

func pushDaemon(t *testing.T, m vm.Machine, body []byte) {
	t.Helper()
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	sum := sha256.Sum256(body)
	req, _ := json.Marshal(map[string]any{
		"op":     "daemon",
		"plugin": "hello",
		"name":   "hellod",
		"sha256": hex.EncodeToString(sum[:]),
		"size":   len(body),
	})
	if _, err := c.Write(append(req, '\n')); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
}

func startHello(t *testing.T, m vm.Machine) {
	t.Helper()
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	req, _ := json.Marshal(map[string]any{
		"op": "start",
		"daemons": []map[string]any{{
			"plugin":   "hello",
			"name":     "hellod",
			"channels": []string{"api", "secret"},
		}},
	})
	if _, err := c.Write(append(req, '\n')); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
}

func pingHello(t *testing.T, m vm.Machine) {
	t.Helper()
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	enc := wire.NewEncoder(c)
	if err := enc.Encode(wire.Control{
		Daemon: "hellod",
		Msg:    json.RawMessage(`{"jsonrpc":"2.0","id":1,"method":"ping"}`),
	}); err != nil {
		t.Fatal(err)
	}
	dec := wire.NewDecoder(c)
	got, err := dec.Decode()
	if err != nil {
		t.Fatal(err)
	}
	if got.Daemon != "hellod" || !strings.Contains(string(got.Msg), `"pong":true`) {
		t.Fatalf("ping reply %+v %s", got, got.Msg)
	}
}

func readHelloChannel(t *testing.T, m vm.Machine) {
	t.Helper()
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if err := wire.WriteOpen(c, wire.Open{Plugin: "hello", Daemon: "hellod", Channel: "api"}); err != nil {
		t.Fatal(err)
	}
	if err := wire.ReadReply(c); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.0\r\nHost: vault\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(c)
	if err != nil && !errors.Is(err, io.EOF) {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "hello from prod") {
		t.Fatalf("channel body %q", body)
	}
}

func dumpConsole(t *testing.T, dir string) {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(dir, "*.console.log"))
	if len(matches) == 0 {
		t.Logf("console: no log in %s", dir)
		return
	}
	path := matches[0]
	f, err := os.Open(path)
	if err != nil {
		t.Logf("console: %v", err)
		return
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		t.Logf("console| %s", sc.Text())
	}
}
