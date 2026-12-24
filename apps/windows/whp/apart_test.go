//go:build vmtest && windows

package whp_test

import (
	"context"
	"errors"
	"flag"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dlebee/credential-vault/apps/windows/whp"
	"github.com/dlebee/credential-vault/core/ports/vm"
	"github.com/dlebee/credential-vault/guest/agent"
)

// -apart runs the same tests with every VM in its own process, as the app does.
var apart = flag.Bool("apart", false, "each VM in its own process")

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == whp.HostArg {
		os.Exit(whp.Host())
	}
	if len(os.Args) > 1 && os.Args[1] == whp.BoxArg {
		os.Exit(whp.BoxHost())
	}
	flag.Parse()
	os.Exit(m.Run())
}

type crasher interface {
	vm.Machine
	Crash() error
}

func hypervisor(t *testing.T, cfg whp.Config) vm.Hypervisor {
	t.Helper()
	if !*apart {
		return whp.New(cfg)
	}
	h, err := whp.NewApart(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func needApart(t *testing.T) {
	if !*apart {
		t.Skip("needs -apart")
	}
}

// Several vaults are open at once, and one ending leaves the others alone.
func TestSeveralApart(t *testing.T) {
	needApart(t)
	ms := make([]crasher, 3)
	for i := range ms {
		ms[i], _, _ = bootVault(t, "v"+strconv.Itoa(i))
	}
	if err := ms[0].Crash(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, m := range ms[1:] {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 200; i++ {
				if err := agentPing(m); err != nil {
					t.Error(err)
					return
				}
			}
		}()
	}
	wg.Wait()
	if _, err := ms[0].Dial(context.Background(), agent.DefaultVsockPort); !errors.Is(err, vm.ErrDone) {
		t.Fatal(err)
	}
}

func hosts(t *testing.T) []int {
	out, err := exec.Command("powershell", "-NoProfile", "-Command",
		"Get-CimInstance Win32_Process -Filter 'ParentProcessId="+strconv.Itoa(os.Getpid())+"' | Where-Object Name -ne powershell.exe | Where-Object CommandLine -like '*"+whp.HostArg+"*' | ForEach-Object ProcessId").Output()
	if err != nil {
		t.Fatal(err)
	}
	var ids []int
	for _, f := range strings.Fields(string(out)) {
		n, _ := strconv.Atoi(f)
		ids = append(ids, n)
	}
	return ids
}

// The VM's process is killed: that is a crash, and it says so.
func TestProcessKilled(t *testing.T) {
	needApart(t)
	m, _, _ := bootVault(t, "killed")
	ids := hosts(t)
	if len(ids) != 1 {
		t.Fatalf("%d VM processes, want 1", len(ids))
	}
	c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan error, 1)
	go func() { _, err := c.Read(make([]byte, 1)); got <- err }()
	time.Sleep(50 * time.Millisecond)
	p, err := os.FindProcess(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-m.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done stayed open")
	}
	if err := <-got; !errors.Is(err, vm.ErrReset) {
		t.Fatalf("read ended with %v", err)
	}
	if _, err := c.Write([]byte("x")); err == nil {
		t.Fatal("wrote to a dead VM")
	}
}

// Nothing is left behind: no process, and no connection held by the guest side.
func TestNoProcessLeft(t *testing.T) {
	needApart(t)
	m, _, _ := bootVault(t, "tidy")
	var open []net.Conn
	for i := 0; i < 50; i++ {
		c, err := m.Dial(context.Background(), agent.DefaultVsockPort)
		if err != nil {
			t.Fatal(err)
		}
		open = append(open, c)
	}
	if err := m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, c := range open {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) || errors.Is(err, vm.ErrReset) {
			t.Fatalf("after Stop: %v", err)
		}
	}
	if ids := hosts(t); len(ids) != 0 {
		t.Fatalf("processes left: %v", ids)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := m.Start(ctx); err == nil {
		t.Fatal("started again")
	}
}
