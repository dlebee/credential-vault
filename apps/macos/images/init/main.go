//go:build linux

// Command init is the vault's /init. There is no base image: this process
// loads the virtio and disk modules, starts the vault agent on vsock, and
// unlocks the LUKS2 data disk when the host sends the key.
package main

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/dlebee/credential-vault/guest/agent"
	"github.com/dlebee/credential-vault/guest/supervisor"
	"github.com/dlebee/credential-vault/spec/vmux"
	"golang.org/x/sys/unix"
)

// vaultFiles is the open-file limit for init and everything it starts. The
// kernel's default of 1024 (4096 hard) is used up by a Mac program that
// holds a few thousand connections open through a channel, such as a
// cluster watcher on every context: each one is a vsock, a socket to the
// daemon and an upstream connection.
const vaultFiles = 1 << 20

// raiseFileLimit sets the open-file limit (soft and hard) before any daemon
// starts, so they all inherit it. It also lifts the kernel-wide limits
// when they are lower.
func raiseFileLimit() {
	for _, f := range []string{"/proc/sys/fs/nr_open", "/proc/sys/fs/file-max"} {
		raw, err := os.ReadFile(f)
		var cur int
		if err == nil {
			fmt.Sscan(strings.TrimSpace(string(raw)), &cur)
		}
		if cur < vaultFiles {
			_ = os.WriteFile(f, []byte(fmt.Sprint(vaultFiles)), 0o644)
		}
	}
	lim := unix.Rlimit{Cur: vaultFiles, Max: vaultFiles}
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		say("open-file limit: %v", err)
	}
}

func say(f string, a ...any) { fmt.Printf("[vault] "+f+"\n", a...) }

func main() {
	if filepath.Base(os.Args[0]) == "cvexec" {
		agent.CVExec()
		return
	}
	if err := run(); err != nil {
		say("fatal: %v", err)
		poweroff()
	}
}

func run() error {
	t0 := time.Now()
	mustMount("devtmpfs", "/dev", "devtmpfs", 0, "")
	mustMount("proc", "/proc", "proc", 0, "")
	mustMount("sysfs", "/sys", "sysfs", 0, "")
	loadModules()
	waitFor("/dev/vda")
	_ = os.MkdirAll("/dev/mapper", 0o755)
	_ = os.MkdirAll("/dev/pts", 0o755)
	_ = unix.Mount("devpts", "/dev/pts", "devpts", 0, "")
	_ = os.MkdirAll("/dev/shm", 0o1777)
	_ = unix.Mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777,size=64m")
	mustMount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777")
	mustMount("tmpfs", "/run", "tmpfs", 0, "mode=0755")
	_ = os.MkdirAll("/root", 0o700)
	_ = unix.Sethostname([]byte("vault"))
	loopbackUp()
	raiseFileLimit()
	_ = os.Setenv("PATH", "/root/.cv/tools:/usr/sbin:/usr/bin:/sbin:/bin")
	_ = os.Setenv("HOME", "/root")

	vault := vaultName()
	disk := &vaultDisk{}
	sup, err := supervisor.New(supervisor.Config{
		Vault:   vault,
		Dir:     "/run/cv",
		DataDir: "/root/.cv/data",
		// One home for the vault: daemons, tools and the shell share it.
		Home: "/root",
		// Daemons run in the same assembled root as the tools they call.
		Root: agent.CurrentRoot,
	})
	if err != nil {
		return fmt.Errorf("supervisor: %w", err)
	}
	ag, err := agent.New(agent.Config{
		Vault:       vault,
		ToolsDir:    "/root/.cv/tools",
		DaemonsDir:  "/root/.cv/daemons",
		RuntimesDir: "/root/.cv/runtimes",
		DataDir:     "/root/.cv/data",
		Supervisor:  sup,
		Unlocker:    disk,
		DialHost:    dialHost,
	})
	if err != nil {
		return fmt.Errorf("agent: %w", err)
	}
	ln, err := agent.ListenVsock(agent.DefaultVsockPort)
	if err != nil {
		return fmt.Errorf("vsock: %w", err)
	}
	say("agent listening on vsock %d", agent.DefaultVsockPort)
	go serveHalt()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- ag.Serve(ctx, ln) }()
	say("ready in %v", time.Since(t0).Round(time.Millisecond))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM, syscall.SIGPWR)
	select {
	case err := <-errc:
		cancel()
		shut, done := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sup.Shutdown(shut)
		done()
		unix.Sync()
		if err != nil {
			return err
		}
		return nil
	case <-sig:
		cancel()
		_ = ln.Close()
		shut, done := context.WithTimeout(context.Background(), 3*time.Second)
		_ = sup.Shutdown(shut)
		done()
		unix.Sync()
		return nil
	}
}

func vaultName() string {
	b, err := os.ReadFile("/proc/cmdline")
	if err != nil {
		return "vault"
	}
	for _, f := range strings.Fields(string(b)) {
		if strings.HasPrefix(f, "cv.vault=") {
			name := strings.TrimPrefix(f, "cv.vault=")
			if validVault(name) {
				return name
			}
		}
	}
	return "vault"
}

func validVault(s string) bool {
	if len(s) < 1 || len(s) > 63 {
		return false
	}
	if s[0] < 'a' || s[0] > 'z' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' {
			continue
		}
		return false
	}
	return true
}

// egressPool carries the vault's outbound connections as streams over a
// few vsock connections to the host (spec/vmux): daemons may hold far more
// connections than the VM can have vsock connections.
var egressPool = &vmux.Pool{Dial: func(context.Context) (net.Conn, error) {
	return dialVsock(hostCID, agentProxyPort)
}}

func dialHost() (net.Conn, error) {
	if c, err := egressPool.Open(context.Background()); err == nil {
		return c, nil
	}
	return dialVsock(hostCID, agentProxyPort)
}

// serveHalt powers the guest off when the host dials vsock 1032.
// Stop uses this so the guest can exit before the force timeout.
// The vmtest also dials it to kill the guest from inside.
func serveHalt() {
	ln, err := agent.ListenVsock(haltVsockPort)
	if err != nil {
		say("halt vsock: %v", err)
		return
	}
	defer ln.Close()
	c, err := ln.Accept()
	if err != nil {
		return
	}
	_ = c.Close()
	say("halt requested")
	poweroff()
}

func mustMount(src, dst, fstype string, flags uintptr, data string) {
	_ = os.MkdirAll(dst, 0o755)
	if err := unix.Mount(src, dst, fstype, flags, data); err != nil {
		say("mount %s: %v", dst, err)
		poweroff()
	}
}

func waitFor(p string) {
	for i := 0; i < 500; i++ {
		if _, err := os.Stat(p); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	say("missing %s", p)
	poweroff()
}

func poweroff() {
	unix.Sync()
	time.Sleep(200 * time.Millisecond)
	_ = unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	os.Exit(1)
}

func loadModules() {
	mods := []string{
		"virtio_mmio", "virtio_pci",
		"vsock", "vmw_vsock_virtio_transport_common", "vmw_vsock_virtio_transport",
		"virtio_blk", "rng-core", "virtio-rng",
		"crc16", "crc32c-cryptoapi", "mbcache", "jbd2", "ext4", "overlay",
		"encrypted-keys", "dm-mod", "dm-crypt", "cryptd", "authenc", "essiv",
		// aesni-intel does not load without gf128mul, and disk encryption then
		// falls back to slow code.
		"aes-ce-blk", "gf128mul", "aesni-intel",
	}
	for _, m := range mods {
		load("/mods/" + m + ".ko")
	}
}

func load(p string) {
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil && err != unix.EEXIST {
		say("module %s: %v", filepath.Base(p), err)
	}
}
