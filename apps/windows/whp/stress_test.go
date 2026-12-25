//go:build vmtest && windows

package whp_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
)

func agentPing(m vm.Machine) error {
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(c, "{\"op\":\"status\"}\n"); err != nil {
		return err
	}
	_, err = c.Read(make([]byte, 1))
	return err
}

// Many short connections at once all get an answer.
func TestManyConnections(t *testing.T) {
	m, dir, _ := bootVault(t, "many")
	var wg sync.WaitGroup
	errs := make(chan error, 2000)
	for w := 0; w < 40; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				if err := agentPing(m); err != nil {
					errs <- err
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	n := 0
	var first error
	for err := range errs {
		if n++; first == nil {
			first = err
		}
	}
	if n > 0 {
		dumpConsole(t, dir)
		t.Fatalf("%d of 2000 failed, first: %v", n, first)
	}
}

func TestDeadlineAndRefusal(t *testing.T) {
	m, _, _ := bootVault(t, "dead")
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	t0 := time.Now()
	_, err = c.Read(make([]byte, 1))
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() || time.Since(t0) > time.Second {
		t.Fatalf("read past the deadline: %v after %v", err, time.Since(t0))
	}
	t0 = time.Now()
	if _, err := m.Dial(context.Background(), 4999); !errors.Is(err, vm.ErrRefused) {
		t.Fatalf("dial a port nobody listens on: %v", err)
	}
	if d := time.Since(t0); d > time.Second {
		t.Fatalf("the refusal took %v", d)
	}
}

// A crash resets open connections; Stop closes them normally.
func TestOpenConnectionsWhenItEnds(t *testing.T) {
	for _, crash := range []bool{true, false} {
		m, _, _ := bootVault(t, "ends")
		c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
		if err != nil {
			t.Fatal(err)
		}
		got := make(chan error, 1)
		go func() { _, err := c.Read(make([]byte, 1)); got <- err }()
		time.Sleep(50 * time.Millisecond)
		if crash {
			err = m.Crash()
		} else {
			err = m.Stop(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
		select {
		case err := <-got:
			if crash != errors.Is(err, vm.ErrReset) {
				t.Fatalf("crash %v: read ended with %v", crash, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the reader never woke")
		}
	}
}

// A wrong key does not open an existing disk, the right one still does, and
// the key is nowhere in the disk file.
func TestWrongKey(t *testing.T) {
	dir := t.TempDir()
	h := hypervisor(t, whp.Config{Images: imagesDir(t), LogDir: dir, DiskBytes: 64 << 20})
	disk := filepath.Join(dir, "disk.img")
	key, bad := make([]byte, 32), make([]byte, 32)
	rand.Read(key)
	rand.Read(bad)
	for i, k := range [][]byte{key, bad, key} {
		m, err := h.Create(context.Background(), vm.Spec{Vault: "key", MemoryMB: 512, CPUs: 1, DiskPath: disk, DiskKey: k})
		if err != nil {
			t.Fatal(err)
		}
		err = m.Start(context.Background())
		if (err == nil) != (i != 1) {
			t.Fatalf("start %d: %v", i, err)
		}
		_ = m.Stop(context.Background())
	}
	raw, err := os.ReadFile(disk)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, key) {
		t.Fatal("the disk key is in the disk file")
	}
}

// Boot the same vault again and again, for the time and for reliability.
func TestBootRepeat(t *testing.T) {
	dir := t.TempDir()
	h := hypervisor(t, whp.Config{Images: imagesDir(t), LogDir: dir})
	key := make([]byte, 32)
	rand.Read(key)
	var took []time.Duration
	for i := 0; i < 41; i++ {
		m, err := h.Create(context.Background(), vm.Spec{Vault: "again", MemoryMB: 1024, CPUs: 2, DiskPath: filepath.Join(dir, "disk.img"), DiskKey: key})
		if err != nil {
			t.Fatal(err)
		}
		t0 := time.Now()
		if err := m.Start(context.Background()); err != nil {
			dumpConsole(t, dir)
			t.Fatalf("boot %d: %v", i, err)
		}
		if i > 0 {
			took = append(took, time.Since(t0))
		} else {
			t.Logf("first boot, with formatting: %v", time.Since(t0).Round(time.Millisecond))
		}
		if err := m.Stop(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	sort.Slice(took, func(i, j int) bool { return took[i] < took[j] })
	t.Logf("unlocked: median %v, slowest %v of %d", took[len(took)/2].Round(time.Millisecond), took[len(took)-1].Round(time.Millisecond), len(took))
}
