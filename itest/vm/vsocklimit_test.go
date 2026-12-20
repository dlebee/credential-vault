//go:build vmtest && fakes && darwin && cgo

package vmtest

import (
	"context"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestVsockLimitMeasure opens raw vsock connections (no mux) into a real
// vault while counting the open files of Apple's VM process, and reports
// where the VM dies. Each connection costs that process one descriptor,
// and the process inherits launchd's soft limit (launchctl limit
// maxfiles). Opt-in: CV_MEASURE_VSOCK=<max connections>.
func TestVsockLimitMeasure(t *testing.T) {
	max, _ := strconv.Atoi(os.Getenv("CV_MEASURE_VSOCK"))
	if max <= 0 {
		t.Skip("set CV_MEASURE_VSOCK=<max connections> to measure")
	}
	before := map[string]bool{}
	out, _ := exec.Command("pgrep", "-f", "com.apple.Virtualization.VirtualMachine").Output()
	for _, p := range strings.Fields(string(out)) {
		before[p] = true
	}
	h := NewHarness(t)
	vault := "vlimit"
	h.CreateVault(vault)
	h.Unlock(vault, "unlock "+vault)
	out, _ = exec.Command("pgrep", "-f", "com.apple.Virtualization.VirtualMachine").Output()
	pid := ""
	for _, p := range strings.Fields(string(out)) {
		if !before[p] {
			pid = p
		}
	}
	fds := func() int {
		o, _ := exec.Command("sh", "-c", "lsof -p "+pid+" 2>/dev/null | awk '$4 ~ /^[0-9]+[urw]/' | wc -l").Output()
		n, _ := strconv.Atoi(strings.TrimSpace(string(o)))
		return n
	}
	lim, _ := exec.Command("launchctl", "limit", "maxfiles").Output()
	t.Logf("VM process %s; launchctl limit: %s; descriptors at start: %d", pid, strings.Join(strings.Fields(string(lim)), " "), fds())
	m := h.Hyper.machine(vault)
	var held []net.Conn
	defer func() {
		for _, c := range held {
			c.Close()
		}
	}()
	step := max / 10
	if step < 1 {
		step = 1
	}
	for i := 1; i <= max; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		c, err := m.Dial(ctx, 1031)
		cancel()
		if err != nil {
			t.Logf("RESULT: connection %d failed (%v); VM process descriptors now %d", i, err, fds())
			return
		}
		held = append(held, c)
		if i%step == 0 {
			t.Logf("held %d: VM process descriptors %d", i, fds())
		}
		select {
		case <-m.Done():
			t.Logf("RESULT: VM stopped after %d connections", i)
			return
		default:
		}
	}
	t.Logf("RESULT: held all %d connections; VM process descriptors %d", max, fds())
}
