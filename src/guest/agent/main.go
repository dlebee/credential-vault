//go:build linux

// The vault's /init. It runs inside the vault VM, which has no network card.
//
//  1. Load drivers, mount /dev, /proc, /sys, /tmp, /dev/pts and /dev/shm,
//     set the hostname, bring up loopback only. There is no base image (lab
//     e16): the agent stays in the initramfs and never chroots.
//  2. Wait for the host to send the disk key over vsock (port 1023), with
//     the current time (the guest has no trustworthy clock; TLS needs one).
//  3. Map the encrypted data disk with dm-crypt (plain aes-xts, no header),
//     format it on first use (the initramfs's own mke2fs), and mount it at
//     /root, so logins such as ~/.azure live only on the encrypted disk.
//     Then assemble the root every program runs in from the runtimes
//     installed on that disk (runtimes.go).
//  4. Relay 127.0.0.1:3128 to the host's egress proxy (vsock 3128).
//  5. Run commands the host sends (vsock 1024), streaming their output.
//
// Proven in lab experiments e01–e04.
package main

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/crypto/hkdf"
	"golang.org/x/sys/unix"
)

const (
	keyPort   = 1023
	cmdPort   = 1024
	proxyPort = 3128
	hostCID   = 2
)

var env = []string{
	"PATH=" + vaultPath, "HOME=/root",
	"HTTPS_PROXY=http://127.0.0.1:3128", "HTTP_PROXY=http://127.0.0.1:3128",
	"AZURE_CORE_COLLECT_TELEMETRY=no", "LANG=C.UTF-8",
	"GH_TELEMETRY=false", "DO_NOT_TRACK=1", "GH_NO_UPDATE_NOTIFIER=1", "GH_PROMPT_DISABLED=1",
}

// vaultPath puts the plugins' tools (shims on the encrypted disk, lab e14)
// and the agent's helpers first.
const vaultPath = "/root/.cv/bin:/run/cv/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"

func say(f string, a ...any) { fmt.Printf("[vault] "+f+"\n", a...) }

func main() {
	// The agent's own environment is what kubectl exec plugins (kubelogin) inherit.
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		os.Setenv(k, v)
	}
	if filepath.Base(os.Args[0]) == "cvexec" {
		cvexec() // a plugin launcher (runtimes.go), not /init
		return
	}
	if filepath.Base(os.Args[0]) == "cv-open-url" {
		cvOpenURL() // GH_BROWSER for the exec service (exec.go)
		return
	}
	t0 := time.Now()
	mount("devtmpfs", "/dev", "devtmpfs", 0, "")
	mount("proc", "/proc", "proc", 0, "")
	mount("sysfs", "/sys", "sysfs", 0, "")
	for _, m := range []string{"vsock", "vmw_vsock_virtio_transport_common", "vmw_vsock_virtio_transport",
		"virtio_blk", "crc16", "crc32c-cryptoapi", "mbcache", "jbd2", "ext4", "overlay",
		"encrypted-keys", "dm-mod", "dm-crypt"} {
		load("/mods/" + m + ".ko")
	}
	waitFor("/dev/vda") // the encrypted data disk: the only disk (no base image)
	mount("tmpfs", "/tmp", "tmpfs", 0, "mode=1777")
	mount("tmpfs", "/cvrw", "tmpfs", 0, "size=512m") // the roots' writable layers
	os.MkdirAll("/dev/pts", 0o755)
	unix.Mount("devpts", "/dev/pts", "devpts", 0, "")
	os.MkdirAll("/dev/shm", 0o1777)
	unix.Mount("tmpfs", "/dev/shm", "tmpfs", 0, "mode=1777,size=64m") // Python multiprocessing (lab e16, Q6)
	unix.Sethostname([]byte("vault"))

	key, now, fresh := receiveKey()
	tv := unix.NsecToTimeval(now * 1e9)
	unix.Settimeofday(&tv)
	tk := time.Now()

	must(dmCrypt("vault", "/dev/vda", key))
	for i := range key {
		key[i] = 0
	}
	waitFor("/dev/dm-0")
	os.MkdirAll("/root", 0o700)
	if fresh {
		// The host just created this disk: format it once, with the
		// initramfs's own mke2fs. A mount failure on an existing disk never
		// formats it, so data can't be wiped.
		say("formatting the new encrypted data disk")
		if out, ferr := exec.Command("/sbin/mke2fs", "-q", "-t", "ext4", "-L", "cvdata", "/dev/dm-0").CombinedOutput(); ferr != nil {
			say("mkfs failed: %v %s", ferr, out)
			poweroff()
		}
	}
	if err := unix.Mount("/dev/dm-0", "/root", "ext4", 0, ""); err != nil {
		say("cannot open the encrypted data disk: %v", err)
		poweroff()
	}
	os.Chmod("/root", 0o700)
	cleanStaging() // an install cut off by a lock leaves its staging folder
	cleanRuntimes()
	migrateOldTools()
	startCommandLog()
	setupRoots()
	say("root assembled in %v (%s)", time.Since(tk).Round(time.Millisecond), rootSummary())
	loopbackUp()
	go relay()
	startKubeProxy()
	startGitServices()
	startGitHTTP()
	sfd := shellListen()
	go shellService(sfd)
	efd := execListen()
	go execService(efd)
	say("ready in %v", time.Since(t0).Round(time.Millisecond))
	serveCommands()
}

// receiveKey waits for {"key": hex32, "unix": seconds, "fresh": bool}.
func receiveKey() ([]byte, int64, bool) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	must(err)
	must(unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: keyPort}))
	must(unix.Listen(fd, 1))
	say("waiting for the disk key")
	nfd, _, err := unix.Accept(fd)
	must(err)
	unix.Close(fd)
	c := os.NewFile(uintptr(nfd), "key")
	defer c.Close()
	var msg struct {
		Key   string `json:"key"`
		Unix  int64  `json:"unix"`
		Fresh bool   `json:"fresh"`
	}
	must(json.NewDecoder(c).Decode(&msg))
	k, err := hex.DecodeString(msg.Key)
	if err != nil || len(k) != 32 {
		say("bad key message")
		poweroff()
	}
	c.Write([]byte("ok\n"))
	return k, msg.Unix, msg.Fresh
}

// --- commands ---------------------------------------------------------------

type cmdReq struct {
	Argv    []string `json:"argv"`
	Timeout int      `json:"timeoutSeconds"`
}

// Each output line is sent as {"line": "..."}; the last message is {"exit": n}.
func serveCommands() {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
	must(err)
	must(unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: cmdPort}))
	must(unix.Listen(fd, 8))
	for {
		nfd, _, err := unix.Accept(fd)
		if err != nil {
			continue
		}
		go runOne(os.NewFile(uintptr(nfd), "cmd"))
	}
}

func runOne(c *os.File) {
	defer c.Close()
	var req cmdReq
	if err := json.NewDecoder(c).Decode(&req); err != nil || len(req.Argv) == 0 {
		return
	}
	enc := json.NewEncoder(c)
	if len(req.Argv) == 1 && req.Argv[0] == "sync" {
		// The host's Stop asks for this before powering off; the vault may
		// have no runtimes at all, so the agent does it itself.
		unix.Sync()
		enc.Encode(map[string]any{"exit": 0})
		return
	}
	cmd := exec.Command(req.Argv[0], req.Argv[1:]...)
	cmd.Env, cmd.Dir = env, "/root"
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	release, err := inRoot(cmd)
	if err != nil {
		enc.Encode(map[string]any{"line": err.Error()})
		enc.Encode(map[string]any{"exit": 127})
		return
	}
	defer release()
	pr, pw := io.Pipe()
	cmd.Stdout, cmd.Stderr = pw, pw
	if err := cmd.Start(); err != nil {
		enc.Encode(map[string]any{"line": err.Error()})
		enc.Encode(map[string]any{"exit": 127})
		return
	}
	go func() {
		sc := bufio.NewScanner(pr)
		for sc.Scan() {
			enc.Encode(map[string]any{"line": sc.Text()})
		}
	}()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait(); pw.Close() }()
	to := time.Duration(req.Timeout) * time.Second
	if to <= 0 {
		to = 10 * time.Minute
	}
	exit := 0
	select {
	case err := <-done:
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		}
	case <-time.After(to):
		syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		<-done
		exit = -1
	}
	time.Sleep(50 * time.Millisecond) // let the last lines flush
	enc.Encode(map[string]any{"exit": exit})
}

// --- network ----------------------------------------------------------------

func relay() {
	ln, err := net.Listen("tcp", "127.0.0.1:3128")
	if err != nil {
		say("relay: %v", err)
		return
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func() {
			defer c.Close()
			fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM, 0)
			if err != nil {
				return
			}
			if err := unix.Connect(fd, &unix.SockaddrVM{CID: hostCID, Port: proxyPort}); err != nil {
				unix.Close(fd)
				return
			}
			v := os.NewFile(uintptr(fd), "egress")
			defer v.Close()
			done := make(chan struct{})
			go func() {
				io.Copy(v, c)
				unix.Shutdown(fd, unix.SHUT_WR) // pass the half-close on
				close(done)
			}()
			io.Copy(c, v)
			c.(*net.TCPConn).CloseWrite()
			<-done
		}()
	}
}

func loopbackUp() {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return
	}
	defer unix.Close(fd)
	var ifr [40]byte
	copy(ifr[:], "lo")
	unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCGIFFLAGS, uintptr(unsafe.Pointer(&ifr[0])))
	*(*uint16)(unsafe.Pointer(&ifr[16])) |= unix.IFF_UP | unix.IFF_RUNNING
	unix.Syscall(unix.SYS_IOCTL, uintptr(fd), unix.SIOCSIFFLAGS, uintptr(unsafe.Pointer(&ifr[0])))
}

// --- dm-crypt ---------------------------------------------------------------

// dmCrypt maps dev through aes-xts-plain64 with a 64-byte key derived from
// the 32-byte disk key, using raw device-mapper ioctls (no cryptsetup).
func dmCrypt(name, dev string, diskKey []byte) error {
	xts := make([]byte, 64)
	if _, err := io.ReadFull(hkdf.New(sha256.New, diskKey, nil, []byte("credential-vault/dm-crypt/aes-xts/v1")), xts); err != nil {
		return err
	}
	defer func() {
		for i := range xts {
			xts[i] = 0
		}
	}()
	b, err := os.ReadFile("/sys/block/" + strings.TrimPrefix(dev, "/dev/") + "/size")
	if err != nil {
		return err
	}
	sectors, _ := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	table := "aes-xts-plain64 " + hex.EncodeToString(xts) + " 0 " + dev + " 0"
	err = dmCreate(name, sectors, "crypt", table)
	tb := []byte(table)
	for i := range tb {
		tb[i] = 0
	}
	return err
}

const (
	dmHdr     = 312
	dmSpec    = 40
	dmCreateN = 3
	dmSuspN   = 6
	dmLoadN   = 9
)

func dmIoc(nr uintptr) uintptr { return 3<<30 | dmHdr<<16 | 0xfd<<8 | nr }

func dmHeader(name string, size int) []byte {
	b := make([]byte, size)
	binary.LittleEndian.PutUint32(b[0:], 4)
	binary.LittleEndian.PutUint32(b[12:], uint32(size))
	binary.LittleEndian.PutUint32(b[16:], dmHdr)
	copy(b[48:48+127], name)
	return b
}

func dmCall(nr uintptr, b []byte) error {
	ctl, err := os.OpenFile("/dev/mapper/control", os.O_RDWR, 0)
	if err != nil {
		return err
	}
	defer ctl.Close()
	if _, _, e := unix.Syscall(unix.SYS_IOCTL, ctl.Fd(), dmIoc(nr), uintptr(unsafe.Pointer(&b[0]))); e != 0 {
		return e
	}
	return nil
}

func dmCreate(name string, sectors uint64, target, params string) error {
	if err := dmCall(dmCreateN, dmHeader(name, dmHdr+64)); err != nil {
		return fmt.Errorf("DM_DEV_CREATE: %w", err)
	}
	p := append([]byte(params), 0)
	plen := (len(p) + 7) &^ 7
	b := dmHeader(name, dmHdr+dmSpec+plen)
	binary.LittleEndian.PutUint32(b[20:], 1)
	s := b[dmHdr:]
	binary.LittleEndian.PutUint64(s[8:], sectors)
	copy(s[24:40], target)
	copy(s[dmSpec:], p)
	err := dmCall(dmLoadN, b)
	for i := range b {
		b[i] = 0
	}
	if err != nil {
		return fmt.Errorf("DM_TABLE_LOAD: %w", err)
	}
	if err := dmCall(dmSuspN, dmHeader(name, dmHdr+64)); err != nil {
		return fmt.Errorf("DM resume: %w", err)
	}
	return nil
}

// --- helpers ----------------------------------------------------------------

func mount(src, dst, fstype string, flags uintptr, data string) {
	os.MkdirAll(dst, 0o755)
	must(unix.Mount(src, dst, fstype, flags, data))
}

func load(p string) {
	f, err := os.Open(p)
	must(err)
	defer f.Close()
	if err := unix.FinitModule(int(f.Fd()), "", 0); err != nil && err != unix.EEXIST {
		say("module %s: %v", p, err)
	}
}

func waitFor(p string) {
	for i := 0; i < 300; i++ {
		if _, err := os.Stat(p); err == nil {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	say("missing %s", p)
	poweroff()
}

func must(err error) {
	if err != nil {
		say("fatal: %v", err)
		poweroff()
	}
}

func poweroff() {
	unix.Sync()
	time.Sleep(200 * time.Millisecond)
	unix.Reboot(unix.LINUX_REBOOT_CMD_POWER_OFF)
	os.Exit(1)
}
